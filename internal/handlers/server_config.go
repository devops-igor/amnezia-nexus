package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// GetServerConfigHandler retrieves configuration text for a server protocol.
func (h *Handlers) GetServerConfigHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req models.ProtocolRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	req.Protocol = models.NormalizeProtocol(req.Protocol)
	if !models.IsValidProtocol(req.Protocol) {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}

	if req.Protocol == models.ProtocolVLESS || req.Protocol == models.ProtocolNaive {
		session := h.GetSession(r)
		if session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return
		}
	}

	configPath, ok := models.ConfigPathForProtocol(req.Protocol)
	if !ok {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	client, err := h.GetSSHClient(ctx, server)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "connection_failed", "SSH connection failed")
		return
	}

	if req.Protocol == "awg" && h.awgMgr != nil {
		out, readErr := h.awgMgr.ReadConfiguration(ctx, server)
		if readErr != nil {
			h.JSONError(w, http.StatusInternalServerError, "read_failed", "Failed to read AWG configuration")
			return
		}
		h.JSON(w, http.StatusOK, map[string]any{"status": "ok", "config": out})
		return
	}
	// A telemt read must return the stored document or an error. The generic read
	// below goes through the shared command runner, which trims every reply, so it
	// would hand the editor a document that differs from the file on the host and a
	// save from that view would rewrite the file with the trailing bytes removed.
	// An unreadable file is an error rather than placeholder text: placeholder text
	// is savable, so it would overwrite settings the operator never saw.
	if req.Protocol == "telemt" {
		h.writeTelemtServerConfig(w, ctx, client, serverID, configPath)
		return
	}

	out, _, code, err := client.RunSudoCommand(ctx, fmt.Sprintf("cat %s 2>/dev/null", ssh.EscapeShellArg(configPath)))
	if err != nil || code != 0 {
		out = "# Configuration not found or empty"
	}

	h.JSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"config": out,
	})
}

// errTelemtSettingsNotCarriable reports a stored settings file that cannot be
// carried as a JSON string. A JSON string is UTF-8, so returning other bytes
// would replace them: the read refuses rather than handing the editor a document
// that differs from the file.
var errTelemtSettingsNotCarriable = errors.New("telemt settings cannot be carried as text")

// writeTelemtServerConfig answers the editor read for telemt: the stored document
// or an error, and never text that stands in for a file the panel could not read.
func (h *Handlers) writeTelemtServerConfig(w http.ResponseWriter, ctx context.Context, client ssh.SSHClient, serverID int64, configPath string) {
	config, err := readTelemtConfig(ctx, client, configPath)
	if err != nil {
		slog.Warn("telemt configuration read failed", "server_id", serverID, "error", err)
		h.JSONError(w, http.StatusInternalServerError, "read_failed", "Failed to read telemt configuration")
		return
	}
	h.JSON(w, http.StatusOK, map[string]any{"status": "ok", "config": config})
}

// readTelemtConfig returns the stored telemt settings document exactly as the
// host holds it, so an unchanged editor session saves the same bytes back.
//
// The document is returned as bytes rather than parsed: this read has no
// knowledge of the settings grammar, which is what makes it faithful for any
// content the daemon's own file may hold.
func readTelemtConfig(ctx context.Context, client ssh.SSHClient, configPath string) (string, error) {
	stored, err := ssh.ReadFileExact(ctx, client, configPath)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(stored) {
		return "", errTelemtSettingsNotCarriable
	}
	return string(stored), nil
}

// SaveServerConfigHandler overwrites configuration text for a server protocol.
func (h *Handlers) SaveServerConfigHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req models.ServerConfigSaveRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	// A telemt save stores the operator's text as MTProxyL's settings file, and
	// MTProxyL applies only what its own loader recognizes. Text that loader
	// would ignore, drop or silently replace is refused here, before the server
	// is contacted, so no file on the host can be rewritten with settings the
	// service will not use.
	if req.Protocol == "telemt" {
		if refusal := mtproxyl.ValidateSettingsText(req.Config); refusal != nil {
			slog.Warn("telemt settings save refused", "server_id", serverID, "error", refusal)
			h.JSONError(w, http.StatusBadRequest, "settings_not_appliable", refusal.Error())
			return
		}
	}

	if req.Protocol == models.ProtocolVLESS || req.Protocol == models.ProtocolNaive {
		session := h.GetSession(r)
		if session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return
		}
	}

	if req.Protocol == "awg" {
		params, _, err := awg.ParseServerConfig(req.Config)
		if err != nil {
			h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
			return
		}
		if len(params) > 0 {
			if err := awg.ValidateAWGParams(params); err != nil {
				h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
				return
			}
		}
	}

	if _, ok := models.ConfigPathForProtocol(req.Protocol); !ok {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	client, err := h.GetSSHClient(ctx, server)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "connection_failed", "SSH connection failed")
		return
	}

	if req.Protocol == "awg" && h.awgMgr != nil {
		saveErr := h.awgMgr.WriteConfigurationWithPostApply(ctx, server, req.Config, func(txCtx context.Context) error {
			err := h.reconcileAWGServerIdentity(txCtx, server, req.Config)
			if errors.Is(err, vpn.ErrVPNRollbackFailed) {
				return errors.Join(awg.ErrConfigurationPostApplyKeepApplied, err)
			}
			return err
		})
		if saveErr != nil {
			h.writeAWGSaveError(w, ctx, server, saveErr)
			return
		}

		h.audit(r, "server.config_save", map[string]any{"server_id": serverID, "protocol": req.Protocol})
		h.JSONOK(w)
		return
	}
	if h.saveXrayOrNaiveConfig(w, r, server, req) {
		return
	}
	h.saveRawServerConfig(w, r, client, req)
}

// writeXrayOrNaiveSaveError maps a NaiveProxy or Xray save failure to its response: the fixed
// remote lock refusal instruction first, then the invalid-configuration detail, then the
// generic failure.
func (h *Handlers) writeXrayOrNaiveSaveError(w http.ResponseWriter, serverID int64, saveErr error) {
	if h.writeRemoteLockRefusalError(w, serverID, saveErr) {
		return
	}
	if errors.Is(saveErr, xray.ErrInvalidConfiguration) || errors.Is(saveErr, naive.ErrInvalidConfiguration) {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", saveErr.Error())
		return
	}
	h.JSONError(w, http.StatusInternalServerError, "apply_failed", "Failed to apply config")
}

// writeInstallError maps a protocol install failure to its response: the fixed remote lock
// refusal instruction first, then the refusal of a request that would replace an existing
// installation with different settings, then an installation that cannot serve the port
// its configuration uses, then the pre-flight DNS validation detail, then the generic
// failure.
func (h *Handlers) writeInstallError(w http.ResponseWriter, serverID int64, err error) {
	if h.writeRemoteLockRefusalError(w, serverID, err) {
		return
	}
	// An install never replaces the installation already on the host, so a request
	// that asks for different settings is refused rather than applied. That refusal
	// is the only text that tells an operator which request path can change an
	// installed server, so it is returned to the caller instead of being logged and
	// replaced by the generic failure below.
	if errors.Is(err, awg.ErrAWGInstallIntentConflict) {
		h.JSONError(w, http.StatusConflict, "install_intent_conflict", err.Error())
		return
	}
	// The container publishes the listen port, so an installation whose mapping does
	// not forward it cannot converge by saving configuration. The refusal names the
	// only path that can change the publication, and it is a constant plus validated
	// values, so it discloses nothing observed on the node.
	if errors.Is(err, awg.ErrAWGInstallPortNotPublished) {
		h.JSONError(w, http.StatusConflict, "install_port_not_published", err.Error())
		return
	}
	// The port can be forwarded on the right number but a host address that does
	// not cover the address clients are told to use. Saying so is what separates a
	// misconfigured host publication from an unpublished port, and neither a
	// configuration save nor a reinstall can change it.
	if errors.Is(err, awg.ErrAWGInstallAddressNotPublished) {
		h.JSONError(w, http.StatusConflict, "install_address_not_published", err.Error())
		return
	}
	// A hostname the panel does not resolve and a publication that serves one
	// address family: the endpoint may be reachable, but this check cannot prove
	// it, so the installation is not reported as complete. The honest response is
	// that coverage is unverified, not that it is known to be wrong.
	if errors.Is(err, awg.ErrAWGInstallAddressUnverified) {
		h.JSONError(w, http.StatusConflict, "install_address_unverified", err.Error())
		return
	}
	if errors.Is(err, naive.ErrDNSValidation) || strings.Contains(err.Error(), "pre-flight DNS validation failed") {
		h.JSONError(w, http.StatusBadRequest, "dns_validation_failed", err.Error())
		return
	}
	if h.writeXrayInstallError(w, err) {
		return
	}
	h.JSONError(w, http.StatusInternalServerError, "install_failed", "Failed to install protocol")
}

// writeXrayInstallError maps an Xray install failure to its operator-visible
// response: the target revalidation refusal detail first, then the recovery
// outcomes. The fixed details for the launch outcomes keep raw remote command
// output out of the API response, and each one reports only what the manager
// established.
//
// A launch error carries the stage sentinel alone only when the previous
// container and configuration were both restored, so the "rolled back" details
// are reachable only for that state. Every other recovery state has its own
// sentinel and says which part of the restoration is missing.
func (h *Handlers) writeXrayInstallError(w http.ResponseWriter, err error) bool {
	if errors.Is(err, xray.ErrTargetRevalidation) {
		h.JSONError(w, http.StatusConflict, "target_revalidation_failed", err.Error())
		return true
	}
	// A failed rollback is the more severe outcome: the previous configuration
	// or container could not be restored, so the operator must check the
	// server.
	if errors.Is(err, xray.ErrXrayRollback) {
		h.JSONError(w, http.StatusInternalServerError, "install_rollback_failed",
			"The Xray change failed and the previous configuration or container could not be restored; check the server before retrying.")
		return true
	}
	// A fresh installation has no previous state to restore: the new
	// configuration stays on disk and the failed container's removal was not
	// confirmed, so this is not reported as a rollback.
	if errors.Is(err, xray.ErrXrayFreshInstallLeftover) {
		h.JSONError(w, http.StatusInternalServerError, "install_fresh_failed",
			fmt.Sprintf("The fresh Xray installation failed: %s. There was no previous configuration to restore, so the new configuration remains on disk and the failed container's removal was not confirmed. Check the server before retrying.",
				xrayLaunchFailureStage(err)))
		return true
	}
	// There was no previous container to restart: the previous configuration
	// was restored, but the failed container's removal was not confirmed.
	if errors.Is(err, xray.ErrXrayConfigRestoredCleanupUnconfirmed) {
		h.JSONError(w, http.StatusInternalServerError, "install_cleanup_unconfirmed",
			fmt.Sprintf("The Xray change failed: %s. The previous configuration was restored, but there was no previous container to restart and the failed container's removal was not confirmed. Check the server before retrying.",
				xrayLaunchFailureStage(err)))
		return true
	}
	// The stage outcomes below are reached only when the previous container
	// and configuration were both restored: the manager attaches no recovery
	// sentinel for that established rollback.
	if errors.Is(err, xray.ErrXrayReadiness) {
		h.JSONError(w, http.StatusConflict, "install_readiness_failed",
			"The new Xray configuration failed its readiness check; the change was rolled back and the previous configuration left in place.")
		return true
	}
	if errors.Is(err, xray.ErrXrayContainerStart) {
		h.JSONError(w, http.StatusConflict, "install_apply_failed",
			"The new Xray container failed to start; the change was rolled back and the previous configuration left in place.")
		return true
	}
	return false
}

// xrayLaunchFailureStage names the launch step the manager's error reports,
// taken from the stage sentinel it preserved. It returns fixed phrases only, so
// no remote command output can reach the API response.
func xrayLaunchFailureStage(err error) string {
	switch {
	case errors.Is(err, xray.ErrXrayReadiness):
		return "the new configuration failed its readiness check"
	case errors.Is(err, xray.ErrXrayContainerStart):
		return "the new container could not be started"
	default:
		return "the new configuration could not be launched"
	}
}

// writeUninstallError maps a protocol uninstall failure to its response: the fixed
// remote lock refusal first, then the generic failure. A refusal is returned before the
// manager's first stop or removal, so its caller must not clean up records either.
func (h *Handlers) writeUninstallError(w http.ResponseWriter, serverID int64, err error) {
	if h.writeRemoteLockRefusalError(w, serverID, err) {
		return
	}
	h.JSONError(w, http.StatusInternalServerError, "uninstall_failed", fmt.Sprintf("Failed to remove protocol container: %v", err))
}

// writeAWGSaveError maps an AWG configuration-save failure to its response: a remote-lock
// quiesce refusal first, then the quarantine the remote rollback failure requires, then the
// existing post-apply and generic outcomes.
func (h *Handlers) writeAWGSaveError(w http.ResponseWriter, ctx context.Context, server *models.Server, saveErr error) {
	if h.writeRemoteLockRefusalError(w, server.ID, saveErr) {
		return
	}
	if errors.Is(saveErr, awg.ErrConfigurationRollbackFailed) && h.vpnSvc != nil {
		quarantineCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		quarantineErr := h.vpnSvc.DisableBackend(quarantineCtx, server.ID)
		cancel()
		if quarantineErr != nil {
			saveErr = errors.Join(saveErr, fmt.Errorf("persist backend quarantine after remote rollback failure: %w", quarantineErr))
		}
		slog.Error("AWG rollback failed; backend quarantined before response", "server_id", server.ID, "error", saveErr)
	}
	if errors.Is(saveErr, awg.ErrConfigurationPostApply) {
		h.JSONError(w, http.StatusInternalServerError, "reconcile_failed", "Failed to reconcile AWG server identity")
		return
	}
	h.JSONError(w, http.StatusInternalServerError, "save_failed", "Failed to apply AWG configuration")
}

// A mutating remote command whose terminal result was never read has not failed.
// The SSH layer reports exactly that shape as ssh.ErrCommandOutcomeUnknown: the
// request may have been dispatched and the effect may have landed, so the answer
// says the outcome is unknown instead of inviting a retry of a change that
// already applied. A definite refusal and an observed nonzero exit stay
// failures, because those were read and they settle the question.
const (
	// rebootOutcomeUnknownCode is the response code for a reboot command whose
	// acknowledgement was never read.
	rebootOutcomeUnknownCode = "reboot_outcome_unknown"
	// rebootOutcomeUnknownDetail is a constant, so it cannot carry remote
	// command output to an operator.
	rebootOutcomeUnknownDetail = "The panel sent the reboot command but read no answer from the server, so the server may be rebooting now. Check whether the server comes back before sending another reboot."
	// configSaveOutcomeUnknownCode is the response code for a raw configuration
	// write whose acknowledgement was never read.
	configSaveOutcomeUnknownCode = "config_save_outcome_unknown"
	// configSaveOutcomeUnknownDetail is a constant for the same reason: the write
	// may or may not have landed, and no observed text is reported with it.
	configSaveOutcomeUnknownDetail = "The panel sent the configuration but read no answer from the server, so the file may or may not have been written. Read the configuration back before saving again."
	// remoteOutcomeUnknownAuditKey is the field the recorded audit event uses to
	// say which of the two outcomes a mutating operation reached.
	remoteOutcomeUnknownAuditKey = "outcome"
	// remoteOutcomeUnknownAuditValue is the recorded value: the operation was
	// dispatched without a terminal result, so it is neither applied nor failed.
	remoteOutcomeUnknownAuditValue = "unknown"
)

// remoteOutcomeUnread reports whether a mutating remote command's failure left its
// terminal result unread.
//
// It matches this package's unknown marker exactly rather than the conservative
// classifier: ssh.CommandOutcomeUnknown also answers true for a bare
// context.Canceled/DeadlineExceeded, which RunSession returns when the session
// never opened, and reporting a command that was never sent as possibly applied
// would be a false unknown that hides a definite non-dispatch.
func remoteOutcomeUnread(err error) bool {
	return errors.Is(err, ssh.ErrCommandOutcomeUnknown)
}

// saveReplaceOutcomeUnread reports whether a raw configuration save may have
// replaced the destination file, which is the only thing that makes its outcome
// unknown.
//
// The save is not one command: the upload creates a private staging directory,
// pre-creates the staging file, transfers the bytes into it, creates the
// destination directory, and only then moves the file into place. A lost reply for
// any of the earlier steps proves the destination still holds what it held — the
// staged bytes are not at the destination, and the deferred cleanup deletes
// staging instead of promoting it — so answering "it may have been saved" there
// would tell the operator that settings which never left the panel may be live.
// ssh marks the move alone with ErrReplaceOutcomeUnknown, so this predicate keys on
// that boundary rather than on the command-level marker every step can carry.
func saveReplaceOutcomeUnread(err error) bool {
	return errors.Is(err, ssh.ErrReplaceOutcomeUnknown)
}

// writeRemoteOutcomeUnread answers a mutating remote operation whose terminal
// result was never read. 202 says the request was accepted and the panel cannot
// say what became of it; the body says the same thing in the record the operator
// reads, and it never reuses the failure code of an observed refusal.
func (h *Handlers) writeRemoteOutcomeUnread(w http.ResponseWriter, code, detail string) {
	h.JSON(w, http.StatusAccepted, map[string]any{
		"status":  "unknown",
		"code":    code,
		"message": detail,
	})
}

// remoteLockQuiesceDetail is the fixed, safe instruction returned when a remote lock
// acquisition is refused because the target host still has an unfinished operation from an
// older panel version. It names the required action, and being a constant it cannot carry
// remote command output to an operator.
const remoteLockQuiesceDetail = "The server still has an unfinished operation from an older panel version. Let those remote operations finish, or clear the leftover lock gate directory on the server once no older panel is running, then try again."

// remoteLockCapabilityDetail is the fixed, safe instruction returned when the target host
// cannot establish the kernel file lock remote locking depends on. It names the prerequisite
// and the administrator action, and states that nothing was changed, because that refusal
// happens before any protected work. Being a constant it cannot carry remote command output.
const remoteLockCapabilityDetail = "The server cannot provide the kernel file lock Nexus requires before it changes anything remotely. Install util-linux (the flock command) and make sure the lock directory is writable on a local filesystem that supports POSIX advisory file locking, then try again. Nothing on the server was changed."

// writeRemoteLockRefusalError writes the fixed operator response for a remote lock refusal and
// reports whether it handled the error: the quiesce instruction for an unfinished older-panel
// operation, and the capability instruction for a host that cannot enforce the kernel lock.
// Every other failure keeps its existing handling.
func (h *Handlers) writeRemoteLockRefusalError(w http.ResponseWriter, serverID int64, err error) bool {
	switch {
	case errors.Is(err, awg.ErrRemoteLockLegacyGateUnproven):
		slog.Warn("remote lock quiesce refusal reported to the operator", "server_id", serverID, "error", err)
		h.JSONError(w, http.StatusConflict, "remote_lock_quiesce_required", remoteLockQuiesceDetail)
		return true
	case errors.Is(err, awg.ErrRemoteLockCapabilityUnsupported):
		slog.Warn("remote lock capability refusal reported to the operator", "server_id", serverID, "error", err)
		h.JSONError(w, http.StatusConflict, "remote_lock_unsupported", remoteLockCapabilityDetail)
		return true
	}
	return false
}

func (h *Handlers) saveRawServerConfig(
	w http.ResponseWriter,
	r *http.Request,
	client ssh.SSHClient,
	req models.ServerConfigSaveRequest,
) {
	configPath, _ := models.ConfigPathForProtocol(req.Protocol)
	serverID, _ := parseServerID(r)
	if err := client.UploadSudoFile(r.Context(), configPath, []byte(req.Config), rawConfigMode(req.Protocol)); err != nil {
		// Only a lost reply for the move into place may mean the file was
		// already replaced; the earlier staging steps fail before anything
		// reaches the destination. The answer says unknown for that case and
		// records the attempt as unknown rather than reporting a failure the
		// panel did not observe.
		if saveReplaceOutcomeUnread(err) {
			h.audit(r, "server.config_save", map[string]any{"server_id": serverID, "protocol": req.Protocol, "error": err, remoteOutcomeUnknownAuditKey: remoteOutcomeUnknownAuditValue})
			h.writeRemoteOutcomeUnread(w, configSaveOutcomeUnknownCode, configSaveOutcomeUnknownDetail)
			return
		}
		h.JSONError(w, http.StatusInternalServerError, "save_failed", "Failed to save config")
		return
	}

	h.audit(r, "server.config_save", map[string]any{"server_id": serverID, "protocol": req.Protocol})
	h.JSONOK(w)
}

func (h *Handlers) saveXrayOrNaiveConfig(
	w http.ResponseWriter,
	r *http.Request,
	server *models.Server,
	req models.ServerConfigSaveRequest,
) bool {
	if (req.Protocol != models.ProtocolVLESS || h.xrayMgr == nil) &&
		(req.Protocol != models.ProtocolNaive || h.naiveMgr == nil) {
		return false
	}

	var saveErr error
	switch req.Protocol {
	case models.ProtocolVLESS:
		saveErr = h.xrayMgr.WriteConfiguration(r.Context(), server, req.Config)
	case models.ProtocolNaive:
		saveErr = h.naiveMgr.WriteConfiguration(r.Context(), server, req.Config)
	}
	if saveErr != nil {
		h.writeXrayOrNaiveSaveError(w, server.ID, saveErr)
		return true
	}

	h.audit(r, "server.config_save", map[string]any{"server_id": server.ID, "protocol": req.Protocol})
	h.JSONOK(w)
	return true
}

// rawConfigMode returns 0600 for secret-bearing configs (Xray config.json, Caddyfile credentials)
// so a raw save never loosens the restrictive mode applied at install time.
func rawConfigMode(protocol string) os.FileMode {
	switch models.NormalizeProtocol(protocol) {
	case models.ProtocolVLESS, models.ProtocolNaive:
		return 0600
	}
	return 0644
}

func (h *Handlers) reconcileAWGServerIdentity(ctx context.Context, server *models.Server, config string) error {
	// The manager holds the per-server transaction lock during this callback.
	// Refresh request metadata here: a queued save may have read it before an
	// earlier save committed, and its rollback must restore that newer generation.
	fresh, err := h.db.GetServer(ctx, server.ID)
	if err != nil {
		return fmt.Errorf("load AWG identity transaction snapshot: %w", err)
	}
	if fresh == nil {
		return errors.New("AWG identity transaction server no longer exists")
	}
	*server = *fresh
	var (
		oldPub string
		oldAWG map[string]any
		hadAWG bool
	)
	if awgProto, ok := server.Protocols["awg"].(map[string]any); ok && awgProto != nil {
		hadAWG = true
		oldAWG = make(map[string]any, len(awgProto))
		for key, value := range awgProto {
			oldAWG[key] = value
		}
		oldPub, _ = awgProto["public_key"].(string)
	}

	newPub, err := awg.ExtractServerPublicKey(config)
	if err != nil {
		return fmt.Errorf("derive AWG configuration identity: %w", err)
	}
	if newPub == "" || newPub == oldPub {
		return nil
	}

	if server.Protocols == nil {
		server.Protocols = make(map[string]any)
	}
	awgProto, ok := server.Protocols["awg"].(map[string]any)
	if !ok || awgProto == nil {
		awgProto = make(map[string]any)
	}
	awgProto["public_key"] = newPub
	server.Protocols["awg"] = awgProto
	if err := h.updateServerProtocols(ctx, server.ID, server.Protocols); err != nil {
		return fmt.Errorf("failed to update server protocols: %w", err)
	}

	if h.vpnSvc != nil {
		if err := h.vpnSvc.UpdateBackendServerPublicKey(ctx, server.ID, newPub); err != nil {
			if errors.Is(err, vpn.ErrVPNRollbackFailed) {
				// The pool accepted the NEW identity but could not compensate back
				// to OLD. Rolling the DB and remote AWG back now would knowingly
				// create a split-brain identity. Keep NEW as the convergence target
				// and quarantine the backend so a stale forwarder device cannot
				// continue carrying traffic while the operator repairs the failure.
				quarantineCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				if quarantineErr := h.vpnSvc.DisableBackend(quarantineCtx, server.ID); quarantineErr != nil {
					return errors.Join(
						fmt.Errorf("failed to reconcile VPN backend public key; keeping newly applied identity because VPN rollback failed: %w", err),
						fmt.Errorf("failed to quarantine backend after VPN rollback failure: %w", quarantineErr),
					)
				}
				return fmt.Errorf("failed to reconcile VPN backend public key; backend quarantined with newly applied identity: %w", err)
			}

			if hadAWG {
				server.Protocols["awg"] = oldAWG
			} else {
				delete(server.Protocols, "awg")
			}

			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if rbErr := h.updateServerProtocols(rollbackCtx, server.ID, server.Protocols); rbErr != nil {
				// The DB still carries NEW while VPN reconciliation compensated
				// to OLD. A blind remote rollback would leave DB NEW / remote+VPN
				// OLD. Keep NEW as the convergence target instead: restore the
				// in-memory protocol view, quarantine the backend fail-closed, and
				// move the disabled VPN tunnel forward to NEW. Even if one of
				// those emergency operations also fails, the backend must not
				// continue serving in a partially reconciled state.
				awgProto["public_key"] = newPub
				server.Protocols["awg"] = awgProto

				quarantineCtx, cancelQuarantine := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancelQuarantine()

				var emergencyErrs []error
				if quarantineErr := h.vpnSvc.DisableBackend(quarantineCtx, server.ID); quarantineErr != nil {
					emergencyErrs = append(emergencyErrs, fmt.Errorf("failed to persist complete backend quarantine: %w", quarantineErr))
				}
				if convergeErr := h.vpnSvc.UpdateBackendServerPublicKey(quarantineCtx, server.ID, newPub); convergeErr != nil {
					emergencyErrs = append(emergencyErrs, fmt.Errorf("failed to converge quarantined VPN backend to new public key: %w", convergeErr))
				}

				baseErr := errors.Join(
					awg.ErrConfigurationPostApplyKeepApplied,
					fmt.Errorf("failed to reconcile VPN backend public key: %w", err),
					fmt.Errorf("failed to rollback server protocols: %w", rbErr),
				)
				return errors.Join(append([]error{baseErr}, emergencyErrs...)...)
			}
			return fmt.Errorf("failed to reconcile VPN backend public key: %w", err)
		}
	}
	return nil
}
