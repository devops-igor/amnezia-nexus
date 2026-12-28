package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/go-chi/chi/v5"
)

// AddServerHandler initiates the SSH connection test and fingerprint retrieval.
func (h *Handlers) AddServerHandler(w http.ResponseWriter, r *http.Request) {
	var req models.AddServerRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	req.Host = models.NormalizeHost(req.Host)
	req.Username = strings.TrimSpace(req.Username)
	if req.Host == "" || req.Username == "" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Host and username are required")
		return
	}
	if req.Password == "" && req.PrivateKey == "" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Password or SSH key is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	sshCfg := ssh.Config{
		Host:       req.Host,
		Port:       req.SSHPort,
		User:       req.Username,
		Password:   req.Password,
		PrivateKey: req.PrivateKey,
		Timeout:    10 * time.Second,
	}

	client, err := ssh.Dial(ctx, sshCfg)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "connection_failed", "SSH connection failed")
		return
	}
	defer client.Close()

	fingerprint := client.CapturedFingerprint()
	serverInfo, _, _, _ := client.RunCommand(ctx, "uname -a 2>/dev/null || cat /etc/os-release 2>/dev/null || echo Linux")
	serverInfo = strings.TrimSpace(serverInfo)

	h.JSON(w, http.StatusOK, map[string]any{
		"status":               "pending_fingerprint_confirmation",
		"fingerprint_required": true,
		"fingerprint":          fingerprint,
		"server_info":          serverInfo,
	})
}

// ConfirmFingerprintHandler persists the server and verified host key fingerprint.
func (h *Handlers) ConfirmFingerprintHandler(w http.ResponseWriter, r *http.Request) {
	var req models.ConfirmFingerprintRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	req.Host = models.NormalizeHost(req.Host)
	req.Username = strings.TrimSpace(req.Username)
	req.Fingerprint = strings.TrimSpace(req.Fingerprint)

	if req.Host == "" || req.Username == "" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Host and username are required")
		return
	}
	if req.Password == "" && req.PrivateKey == "" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Password or SSH key is required")
		return
	}
	if req.Fingerprint == "" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Fingerprint is required")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.Host
	}

	ctx := r.Context()
	server := &models.Server{
		Name:      name,
		Host:      req.Host,
		SSHPort:   req.SSHPort,
		SSHUser:   req.Username,
		SSHPass:   req.Password,
		SSHKey:    req.PrivateKey,
		Protocols: make(map[string]any),
		CreatedAt: time.Now(),
	}

	serverID, err := h.db.CreateServer(ctx, server)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "internal_error", "Failed to save server")
		return
	}

	_ = h.db.SaveKnownHostFingerprint(ctx, serverID, req.Fingerprint)

	h.audit(r, "server.confirm_fingerprint", map[string]any{"server_id": serverID, "name": name, "host": req.Host})

	h.JSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"server_id": serverID,
	})
}

// DeleteServerHandler removes a server and all its associated connections.
func (h *Handlers) DeleteServerHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	force := false
	if q := r.URL.Query().Get("force"); q == "true" || q == "1" {
		force = true
	} else if r.Body != nil {
		var req struct {
			Force bool `json:"force"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&req); err == nil {
			force = req.Force
		}
	}

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	if !h.teardownAdminProtocols(w, r, server, force) {
		return
	}

	if h.vpnSvc != nil {
		if err := h.vpnSvc.DeleteServer(ctx, serverID); err != nil {
			slog.Error("failed to teardown VPN backend for server", "server_id", serverID, "error", err)
			h.JSONError(w, http.StatusInternalServerError, "internal_error", "Failed to teardown VPN backend")
			return
		}
		defer h.vpnSvc.ClearServerDeletedTombstone(serverID)
	}

	if h.sshPool != nil {
		h.sshPool.Remove(serverID)
	}
	h.invalidateServerStats(serverID)

	if _, err := h.db.DeleteConnectionsByServer(ctx, serverID); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to delete server connections")
		return
	}
	if _, err := h.db.DeleteKnownHost(ctx, serverID); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to delete server known host")
		return
	}
	if _, err := h.db.DeleteServer(ctx, serverID); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to delete server")
		return
	}
	h.invalidateServerStats(serverID)

	h.audit(r, "server.delete", map[string]any{"server_id": serverID, "name": server.Name})
	h.JSONOK(w)
}

// RenameServerHandler updates the display name of a server.
func (h *Handlers) RenameServerHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req models.RenameServerRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	if err := h.db.UpdateServer(ctx, serverID, map[string]any{"name": req.Name}); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to update server name")
		return
	}

	h.audit(r, "server.rename", map[string]any{
		"server_id": serverID,
		"old_name":  server.Name,
		"new_name":  req.Name,
	})

	h.JSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"name":   req.Name,
	})
}

// UpdateServerHostHandler updates the host / IP address of a server.
func (h *Handlers) UpdateServerHostHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req models.UpdateServerHostRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	unlock := h.lockServerHost(serverID)
	defer unlock()

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	if server.Host != req.Host {
		// Retire the predecessor host's stats scope before the new host commits;
		// its in-flight refresh must not publish into the updated row.
		h.invalidateServerStats(serverID)
	}
	if err := h.db.UpdateServer(ctx, serverID, map[string]any{"host": req.Host}); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to update server host")
		return
	}

	if h.sshPool != nil && server.Host != req.Host {
		h.sshPool.Remove(serverID)
	}

	if h.vpnSvc != nil {
		if err := h.vpnSvc.UpdateBackendServerHost(ctx, serverID, req.Host); err != nil {
			slog.Error("failed to update VPN backend endpoint, rolling back server host", "server_id", serverID, "err", err)
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()

			var vpnRollbackErr error
			if errors.Is(err, vpn.ErrVPNRollbackFailed) {
				vpnRollbackErr = err
			} else if h.vpnSvc != nil {
				vpnRollbackErr = h.vpnSvc.UpdateBackendServerHost(rollbackCtx, serverID, server.Host)
			}

			tunnelRestored := true
			if errors.Is(vpnRollbackErr, vpn.ErrVPNRollbackFailed) {
				tunnelRestored = false
			} else if currentTun, getErr := h.vpnSvc.GetTunnel(serverID); getErr == nil && currentTun != nil {
				expectedEndpointHost, _, splitErr := net.SplitHostPort(currentTun.Endpoint)
				if splitErr != nil {
					expectedEndpointHost = currentTun.Endpoint
				}
				cleanEndpoint := strings.Trim(strings.TrimSpace(expectedEndpointHost), "[]")
				cleanServerHost := strings.Trim(strings.TrimSpace(server.Host), "[]")
				if cleanEndpoint != cleanServerHost {
					tunnelRestored = false
				}
			} else if vpnRollbackErr != nil {
				tunnelRestored = false
			}

			if tunnelRestored {
				if rbErr := h.db.UpdateServer(rollbackCtx, serverID, map[string]any{"host": server.Host}); rbErr != nil {
					slog.Error("failed to rollback server host after VPN failure", "server_id", serverID, "err", rbErr)
				}
				if h.sshPool != nil && server.Host != req.Host {
					h.sshPool.Remove(serverID)
				}
			} else {
				slog.Error("CRITICAL: VPN backend rollback failed; refusing to restore server host in database to prevent split-brain state",
					"server_id", serverID,
					"server_host_retained", req.Host,
					"original_host", server.Host,
					"err", vpnRollbackErr,
				)
			}
			h.JSONError(w, http.StatusInternalServerError, "vpn_propagation_failed", "Failed to update VPN backend endpoint")
			return
		}
	}

	h.audit(r, "server.update_ip", map[string]any{
		"server_id": serverID,
		"old_host":  server.Host,
		"new_host":  req.Host,
	})

	h.JSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"host":   req.Host,
	})
}

// RebootServerHandler triggers a remote host reboot via SSH.
func (h *Handlers) RebootServerHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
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
	defer h.xrayMgr.BeginServerStatusMutation(server)()
	if _, _, code, err := client.RunSudoCommand(ctx, "nohup reboot > /dev/null 2>&1 &"); err != nil || code != 0 {
		// A lost acknowledgement may mean the host is already going down, so the
		// outcome is reported as unknown instead of inviting a second reboot.
		if remoteOutcomeUnread(err) {
			h.audit(r, "server.reboot", map[string]any{"server_id": serverID, "name": server.Name, "error": err, remoteOutcomeUnknownAuditKey: remoteOutcomeUnknownAuditValue})
			h.writeRemoteOutcomeUnread(w, rebootOutcomeUnknownCode, rebootOutcomeUnknownDetail)
			return
		}
		h.JSONError(w, http.StatusInternalServerError, "operation_failed", fmt.Sprintf("Failed to execute reboot command (code %d): %v", code, err))
		return
	}

	if h.sshPool != nil {
		h.sshPool.Remove(serverID)
	}

	h.audit(r, "server.reboot", map[string]any{"server_id": serverID, "name": server.Name})
	h.JSONOK(w)
}

// ClearServerHandler stops all protocol containers and wipes server configuration.
func (h *Handlers) ClearServerHandler(w http.ResponseWriter, r *http.Request) {
	session := h.GetSession(r)
	if session == nil || !session.IsAdmin() {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return
	}

	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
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

	// The clear is a host-wide teardown; see acquireHostTeardownLock for the
	// resources it takes, their fixed order and the no-effect guarantee of a refusal.
	unlock, ok := h.acquireHostTeardownLock(ctx, w, client, serverID)
	if !ok {
		return
	}
	defer unlock()
	defer h.xrayMgr.BeginServerStatusMutation(server)()

	if err := h.teardownServerContainers(ctx, client); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "operation_failed", fmt.Sprintf("Failed to teardown server containers: %v", err))
		return
	}
	if _, stderr, code, err := client.RunSudoCommand(ctx, "rm -rf /opt/amnezia"); err != nil || code != 0 {
		errMsg := strings.TrimSpace(stderr)
		if err != nil {
			if errMsg != "" {
				errMsg += ": " + err.Error()
			} else {
				errMsg = err.Error()
			}
		}
		h.JSONError(w, http.StatusInternalServerError, "operation_failed", fmt.Sprintf("Failed to clear server directory (code %d): %s", code, errMsg))
		return
	}

	if _, err := h.db.DeleteConnectionsByServer(ctx, serverID); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to delete server connections")
		return
	}
	if err := h.db.UpdateServerProtocols(ctx, serverID, make(map[string]any)); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to clear server protocols")
		return
	}

	h.audit(r, "server.clear", map[string]any{"server_id": serverID, "name": server.Name})
	h.JSONOK(w)
}

// ServerStatsHandler collects telemetry and resource utilization from the remote host.
// Passive polls share one per-host sample for the configured refresh window; an
// explicit ?refresh=true (or ?force=true) request measures live without reading or
// updating that cache. Provider absence, host-key and error responses are unchanged.
func (h *Handlers) ServerStatsHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	ctx := r.Context()
	cache := h.statsCache()
	// Record the cache generation before reading the server row. Identity
	// adoption and retirement based on this row are only honored while the
	// scope is still in this generation; a delayed request cannot invalidate or
	// replace a newer host measurement.
	observed := cache.observe(serverID)
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	// A server the provider's inventory no longer lists is not measured: no SSH
	// session is opened, and the answer says so instead of reporting zeros that
	// would read as a real sample of a healthy or a dead host. Retire any sample
	// retained before that observation so it cannot reappear when the mark clears.
	if server.ProviderAbsent() {
		h.retireServerStatsIfGeneration(serverID, observed)
		h.serverNotMeasured(w)
		return
	}

	identity := serverStatsHostIdentity{host: server.Host, port: server.SSHPort, user: server.SSHUser}
	fetch := func(ctx context.Context) (models.ServerStatsResponse, error) {
		return h.fetchServerStats(ctx, server)
	}
	if serverStatsExplicitRefresh(r) {
		live, err := cache.live(ctx, fetch)
		if err != nil {
			h.writeServerStatsError(w, serverID, observed, err)
			return
		}
		h.writeServerStatsLive(w, live)
		return
	}
	read, err := cache.read(ctx, serverID, identity, observed, fetch)
	if err != nil {
		h.writeServerStatsError(w, serverID, observed, err)
		return
	}
	h.writeServerStatsRead(w, read)
}

// ServerCheckHandler checks connectivity and Docker protocol status on the server.
func (h *Handlers) ServerCheckHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	ctx := r.Context()
	observation := h.xrayMgr.SnapshotServerStatus(serverID)
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	if server.ProviderAbsent() {
		h.serverNotMeasured(w)
		return
	}
	client, err := h.GetSSHClient(ctx, server)
	if errors.Is(err, ssh.ErrProviderAbsent) {
		h.serverNotMeasured(w)
		return
	}
	if err != nil {
		h.JSON(w, http.StatusOK, models.ServerCheckResponse{
			Connection:      "failed",
			DockerInstalled: false,
			Protocols:       make(map[string]any),
		})
		return
	}

	dockerProbe := probeDockerPresence(ctx, client)
	runtimeMissing := dockerRuntimeMissingFor(ctx, client, dockerProbe)
	protocolsStatus := h.queryProtocolsStatus(ctx, server, runtimeMissing)
	absent, err := h.db.IsServerProviderAbsent(ctx, serverID)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read server observation")
		return
	}
	if absent {
		h.serverNotMeasured(w)
		return
	}
	dockerProbe.logFailure(serverID)
	response := models.ServerCheckResponse{
		Connection:      "ok",
		DockerInstalled: dockerProbe.Installed,
		Protocols:       protocolsStatus,
	}
	h.JSON(w, http.StatusOK, h.finalizeServerCheck(ctx, server, observation, response))
}

func setProtocolPortFallback(protoMeta map[string]any, requestPort string) {
	if protoMeta["port"] != nil && protoMeta["port"] != "" {
		return
	}
	if requestPort != "" {
		protoMeta["port"] = requestPort
	}
}

func buildInstallParams(req *models.InstallProtocolRequest, portExplicit bool) map[string]any {
	params := map[string]any{
		"port":          req.Port,
		"port_explicit": portExplicit,
	}
	if req.EngineProfile != "" {
		params["engine_profile"] = req.EngineProfile
	}
	if req.TLSEmulation != nil {
		params["tls_emulation"] = *req.TLSEmulation
	}
	if req.TLSDomain != nil {
		params["tls_domain"] = *req.TLSDomain
	}
	if req.MaxConnections != nil {
		params["max_connections"] = *req.MaxConnections
	}
	if req.AWGProfile != nil {
		params["awg_profile"] = string(*req.AWGProfile)
	}
	if req.AWGCPSProtocol != nil {
		params["awg_cps_protocol"] = *req.AWGCPSProtocol
	}
	if req.AWGHeaderProtection != nil {
		params["awg_header_protection"] = *req.AWGHeaderProtection
	}
	if req.VLESSOptions != nil {
		params["vless_options"] = req.VLESSOptions
		if req.VLESSOptions.FlowSet {
			params["flow"] = req.VLESSOptions.Flow
		}
		if req.VLESSOptions.EngineProfile != "" {
			if _, ok := params["engine_profile"]; !ok {
				params["engine_profile"] = req.VLESSOptions.EngineProfile
			}
		}
	}
	if req.NaiveOptions != nil {
		params["naive_options"] = req.NaiveOptions
	}
	return params
}

func resolveOmittedProtocolPort(req *models.InstallProtocolRequest, server *models.Server) error {
	if req.Port != "" {
		return nil
	}
	if req.VLESSOptions != nil && req.VLESSOptions.Port != "" {
		req.Port = req.VLESSOptions.Port
		return nil
	}
	if req.NaiveOptions != nil && req.NaiveOptions.Port != "" {
		req.Port = req.NaiveOptions.Port
		return nil
	}
	if server.Protocols != nil {
		if protoMeta, ok := server.Protocols[req.Protocol].(map[string]any); ok {
			switch p := protoMeta["port"].(type) {
			case string:
				if p != "" {
					req.Port = p
					return nil
				}
			case int:
				if p > 0 {
					req.Port = strconv.Itoa(p)
					return nil
				}
			case float64:
				if p > 0 {
					req.Port = strconv.Itoa(int(p))
					return nil
				}
			}
		}
	}
	if req.Protocol != models.ProtocolVLESS {
		return errors.New("Port is required for new protocol installation")
	}
	return nil
}

func (h *Handlers) persistInstalledProtocol(
	ctx context.Context,
	serverID int64,
	server *models.Server,
	protocol, reqPort, orderID string,
) (string, error) {
	if server.Protocols == nil {
		server.Protocols = make(map[string]any)
	}
	protoMeta, _ := server.Protocols[protocol].(map[string]any)
	if protoMeta == nil {
		protoMeta = make(map[string]any)
	}
	protoMeta["installed"] = true
	setProtocolPortFallback(protoMeta, reqPort)
	server.Protocols[protocol] = protoMeta
	// orderID names the deployment this installation belongs to, and the write asks that
	// order's own ending inside the store's critical section. An empty id is the
	// administrator's own install, where no order is involved.
	if err := h.db.UpdateServerProtocolsForOrder(ctx, serverID, server.Protocols, orderID); err != nil {
		return "", err
	}
	auditPort := reqPort
	switch p := protoMeta["port"].(type) {
	case string:
		if p != "" {
			auditPort = p
		}
	case int:
		if p > 0 {
			auditPort = strconv.Itoa(p)
		}
	}
	return auditPort, nil
}

// InstallProtocolHandler deploys a VPN protocol backend to the remote server.
func (h *Handlers) InstallProtocolHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req models.InstallProtocolRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return
	}

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	normProto := models.NormalizeProtocol(req.Protocol)
	if normProto == models.ProtocolVLESS || normProto == models.ProtocolNaive {
		session := h.GetSession(r)
		if session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return
		}
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Minute))

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()

	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	protoMgr, err := h.GetProtocolManager(req.Protocol)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", err.Error())
		return
	}

	portExplicit := req.Port != "" ||
		(req.VLESSOptions != nil && req.VLESSOptions.Port != "") ||
		(req.NaiveOptions != nil && req.NaiveOptions.Port != "")

	if err := resolveOmittedProtocolPort(&req, server); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	params := buildInstallParams(&req, portExplicit)

	installStarted := time.Now()
	if err := protoMgr.Install(ctx, server, params); err != nil {
		// duration_ms lets the offline diagnostics collector tell a slow attempt
		// that outlived the client from a fast, hard failure (issue #680).
		slog.Error("protocol install failed", "server_id", serverID, "protocol", req.Protocol, "port", req.Port,
			"duration_ms", time.Since(installStarted).Milliseconds(), "err", err)
		h.writeInstallError(w, serverID, err)
		return
	}

	auditPort, err := h.persistInstalledProtocol(ctx, serverID, server, req.Protocol, req.Port, "")
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to update server protocols")
		return
	}

	h.audit(r, "server.protocol_install", map[string]any{"server_id": serverID, "protocol": req.Protocol, "port": auditPort})
	h.JSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"protocol": req.Protocol,
	})
}

// UninstallProtocolHandler removes a protocol container and removes associated connections.
func (h *Handlers) UninstallProtocolHandler(w http.ResponseWriter, r *http.Request) {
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

	if err := req.Validate(); err != nil {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	normProto := models.NormalizeProtocol(req.Protocol)
	if normProto == models.ProtocolVLESS || normProto == models.ProtocolNaive {
		session := h.GetSession(r)
		if session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return
		}
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	protoMgr, err := h.GetProtocolManager(req.Protocol)
	if err == nil && protoMgr != nil {
		if err := protoMgr.Uninstall(ctx, server); err != nil {
			h.writeUninstallError(w, serverID, err)
			return
		}
	}

	if server.Protocols != nil {
		delete(server.Protocols, req.Protocol)
		if err := h.db.UpdateServerProtocols(ctx, serverID, server.Protocols); err != nil {
			h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to update server protocols")
			return
		}
	}
	if _, err := h.db.DeleteConnectionsByServerAndProtocol(ctx, serverID, req.Protocol); err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to delete server connections")
		return
	}

	h.audit(r, "server.protocol_uninstall", map[string]any{"server_id": serverID, "protocol": req.Protocol})
	h.JSONOK(w)
}

// GetServerReachabilityHandler returns server connectivity and latency status.
func (h *Handlers) GetServerReachabilityHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	ctx := r.Context()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	status, _ := h.db.GetServerStatus(ctx, serverID)

	// A server the provider's inventory no longer lists is not dialed at all: the
	// page poll would otherwise open a TCP connection to an address the panel
	// already has durable evidence is not the provider's. Nothing is measured and
	// the stored reachability observation is left as it was, so this answer stays
	// distinguishable from a measurement that failed.
	if server.ProviderAbsent() {
		absentNow := time.Now().UTC().Format(time.RFC3339)
		absentReach := map[string]any{
			"reachable":       false,
			"latency_ms":      0,
			"status":          string(status),
			"last_checked":    absentNow,
			"provider_absent": true,
		}
		h.JSON(w, http.StatusOK, map[string]any{
			"status":          "ok",
			"reachable":       false,
			"reachability":    absentReach,
			"server_status":   string(status),
			"latency_ms":      0,
			"last_checked":    absentNow,
			"provider_absent": true,
		})
		return
	}

	reachable, latencyMS, status := h.measureServerReachability(ctx, server, status)

	nowStr := time.Now().UTC().Format(time.RFC3339)
	reachMap := map[string]any{
		"reachable":    reachable,
		"latency_ms":   latencyMS,
		"status":       string(status),
		"last_checked": nowStr,
	}

	h.JSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"reachable":     reachable,
		"reachability":  reachMap,
		"server_status": string(status),
		"latency_ms":    latencyMS,
		"last_checked":  nowStr,
	})
}

func parseServerID(r *http.Request) (int64, error) {
	idStr := chi.URLParam(r, "server_id")
	if idStr == "" {
		return 0, fmt.Errorf("missing server_id in URL")
	}
	return strconv.ParseInt(idStr, 10, 64)
}

// ListServersHandler returns all configured servers (with sensitive credentials stripped).
func (h *Handlers) ListServersHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	servers, err := h.db.GetAllServers(ctx)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "internal_error", "Failed to retrieve servers")
		return
	}

	sess := h.GetSession(r)
	isAdminOrSupport := sess != nil && (sess.Role == models.RoleAdmin || sess.Role == models.RoleSupport)

	result := make([]models.ServerItemResponse, 0, len(servers))
	for _, s := range servers {
		if !isAdminOrSupport {
			name := s.Name
			if strings.TrimSpace(name) == "" {
				name = fmt.Sprintf("Server #%d", s.ID)
			}
			sanitizedProtocols := make(map[string]any)
			for proto, pVal := range s.Protocols {
				installed := false
				if m, ok := pVal.(map[string]any); ok {
					if inst, ok := m["installed"].(bool); ok {
						installed = inst
					}
				} else if b, ok := pVal.(bool); ok {
					installed = b
				}
				sanitizedProtocols[proto] = map[string]bool{"installed": installed}
			}

			status := string(s.Status)
			if status == "" {
				status = "online"
			}
			reachable := s.Status == models.ReachabilityOnline || s.Status == ""

			result = append(result, models.ServerItemResponse{
				ID:                  s.ID,
				Name:                name,
				Host:                "",
				SSHPort:             0,
				Username:            "",
				Protocols:           sanitizedProtocols,
				Status:              status,
				Reachable:           &reachable,
				ProviderAbsent:      s.ProviderAbsent(),
				ProviderAbsentSince: s.ProviderAbsentAt,
			})
		} else {
			protoMap := s.Protocols
			if protoMap == nil {
				protoMap = make(map[string]any)
			}
			status := string(s.Status)
			if status == "" {
				status = "unknown"
			}
			var createdAt *time.Time
			if !s.CreatedAt.IsZero() {
				createdAt = &s.CreatedAt
			}
			item := models.ServerItemResponse{
				ID:                  s.ID,
				Name:                s.Name,
				Host:                s.Host,
				SSHPort:             s.SSHPort,
				Username:            s.SSHUser,
				Protocols:           protoMap,
				CreatedAt:           createdAt,
				Status:              status,
				ProviderAbsent:      s.ProviderAbsent(),
				ProviderAbsentSince: s.ProviderAbsentAt,
			}
			h.populateServerEngineStatus(ctx, &item, &s, sess != nil && sess.Role == models.RoleAdmin)
			result = append(result, item)
		}
	}

	h.JSON(w, http.StatusOK, result)
}
