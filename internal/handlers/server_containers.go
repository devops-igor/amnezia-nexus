package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// clearServerContainers names every protocol container an administrative host
// wipe stops and removes before the panel deletes /opt/amnezia. It holds only the
// containers this build manages: the wipe deletes the directory each one mounts,
// so leaving one running would strand a process whose configuration no longer
// exists. A container this build cannot start or address is not listed, because a
// wipe is not the place to remove a service the panel never installed.
var clearServerContainers = []string{
	"amnezia-awg",
	"amnezia-awg2",
	"amnezia-awg-legacy",
	"telemt",
	"amnezia-xray",
	"amnezia-caddy",
}

// teardownServerContainers stops and removes all known protocol containers on the remote host.
// If remote stop or remove fails for any container, it returns an error immediately so the caller
// can abort before wiping configuration directories or database records.
func (h *Handlers) teardownServerContainers(ctx context.Context, client ssh.SSHClient) error {
	for _, c := range clearServerContainers {
		inspectCmd := fmt.Sprintf("docker inspect %s", ssh.EscapeShellArg(c))
		out, errOut, code, err := client.RunSudoCommand(ctx, inspectCmd)
		if err != nil {
			return fmt.Errorf("failed to inspect container %s: %w", c, err)
		}
		if code != 0 {
			combined := strings.ToLower(out + " " + errOut)
			if strings.Contains(combined, "no such") {
				continue
			}
			return fmt.Errorf("failed to inspect container %s (code %d): %s", c, code, strings.TrimSpace(errOut))
		}

		stopCmd := fmt.Sprintf("docker stop %s", ssh.EscapeShellArg(c))
		if out, errOut, code, err := client.RunSudoCommand(ctx, stopCmd); err != nil || code != 0 {
			combined := strings.ToLower(out + " " + errOut)
			if !strings.Contains(combined, "no such") {
				return fmt.Errorf("failed to stop container %s (code %d): %s", c, code, strings.TrimSpace(errOut))
			}
		}
		rmCmd := fmt.Sprintf("docker rm -f %s", ssh.EscapeShellArg(c))
		if out, errOut, code, err := client.RunSudoCommand(ctx, rmCmd); err != nil || code != 0 {
			combined := strings.ToLower(out + " " + errOut)
			if !strings.Contains(combined, "no such") {
				return fmt.Errorf("failed to remove container %s (code %d): %s", c, code, strings.TrimSpace(errOut))
			}
		}
	}
	return nil
}

// serverMutationLockResource names the per-server remote lock resource that the
// container protocol managers serialize their mutations on.
func serverMutationLockResource(serverID int64) string {
	return fmt.Sprintf("server_%d", serverID)
}

// remoteMutationLockResource names the remote lock resource that serializes
// mutations of protocol on this host. AWG anchors its lock to the physical interface
// it manages, while the container protocols share the per-server resource their
// managers already take, so a container-control path takes the same checked boundary
// the protocol's own operations take instead of a separate fence.
func (h *Handlers) remoteMutationLockResource(ctx context.Context, client ssh.SSHClient, serverID int64, protocol string) string {
	if models.NormalizeProtocol(protocol) == models.ProtocolAWG && h.awgMgr != nil {
		return h.awgMgr.ResolveLockResource(ctx, client, serverID)
	}
	return serverMutationLockResource(serverID)
}

// acquireRemoteMutationLock takes the panel's existing checked remote lock for a
// destructive handler before it runs its first remote command, and returns the
// release function with true when the lock is held.
//
// On failure it writes the response itself - the typed capability or quiesce
// instruction, or a generic failure - and returns false. Keeping the refusal in one
// function is deliberate: a caller that inspected the error and chose to continue
// would perform the very mutation the refusal exists to prevent.
func (h *Handlers) acquireRemoteMutationLock(ctx context.Context, w http.ResponseWriter, client ssh.SSHClient, serverID int64, resource string) (func(), bool) {
	unlock, err := awg.AcquireRemoteServerLock(ctx, client, resource)
	if err != nil {
		if !h.writeRemoteLockRefusalError(w, serverID, err) {
			h.JSONError(w, http.StatusInternalServerError, "operation_failed", "Failed to acquire the remote lock for this operation")
		}
		return nil, false
	}
	return unlock, true
}

// acquireHostTeardownLock takes the checked remote locks a host-wide teardown needs
// and reports whether both are held.
//
// The administrative clear stops and removes every protocol container and then
// deletes the configuration directories and the panel's records, so it has to exclude
// two independent remote resources for its whole duration:
//
//   - the per-server resource ("server_<id>") every container-protocol manager
//     serializes its mutations on, and
//   - the AWG interface resource ("iface_<name>") AWG configuration and peer
//     operations serialize on, because this teardown removes the AWG installation
//     those operations modify.
//
// The acquisition order is fixed: the per-server resource first, the AWG interface
// resource second. It cannot form a cycle with any existing holder because no other
// acquisition in the panel takes both resources. AWG configuration and peer writers
// take their manager mutexes and then the interface resource and never the per-server
// one; the Xray and Naive managers take their own mutex and then the per-server
// resource and never the interface one; the Docker bootstrap takes the per-server
// resource alone; the container toggle takes exactly one of the two depending on the
// protocol. A deadlock needs a party that holds one resource and waits for the other,
// so the single per-server -> interface direction introduced here closes no cycle.
// This call also takes no manager mutex while it holds either remote lock, which
// keeps the cycle round 4 removed from AWG uninstall - a manager mutex acquired under
// the interface lock - from reappearing on this path.
//
// A host whose exclusive kernel file lock cannot be established, or whose lock is not
// released within the acquisition budget, is refused as a whole: no container is
// stopped or removed, no directory is deleted and no record is changed. When the
// second acquisition fails the first is released before the refusal is returned, so a
// refused teardown leaves no lock behind. A refusal is never reported as success.
func (h *Handlers) acquireHostTeardownLock(ctx context.Context, w http.ResponseWriter, client ssh.SSHClient, serverID int64) (func(), bool) {
	serverUnlock, ok := h.acquireRemoteMutationLock(ctx, w, client, serverID, serverMutationLockResource(serverID))
	if !ok {
		return nil, false
	}
	// Without an AWG manager this panel cannot run an AWG configuration or peer
	// operation on the host, so only the per-server resource applies.
	if h.awgMgr == nil {
		return serverUnlock, true
	}
	ifaceUnlock, ok := h.acquireRemoteMutationLock(ctx, w, client, serverID, h.awgMgr.ResolveLockResource(ctx, client, serverID))
	if !ok {
		serverUnlock()
		return nil, false
	}
	return func() {
		ifaceUnlock()
		serverUnlock()
	}, true
}

// ToggleContainerHandler starts, stops, or restarts a protocol container.
func (h *Handlers) ToggleContainerHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	var req struct {
		Protocol string `json:"protocol"`
		Action   string `json:"action"`
	}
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

	containerName, ok := models.ContainerNameForProtocol(req.Protocol)
	if !ok {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}

	if req.Action == "" {
		req.Action = "restart"
	}
	if req.Action != "start" && req.Action != "stop" && req.Action != "restart" {
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid action: must be start, stop, or restart")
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

	// Starting, stopping or restarting a protocol container is a remote mutation, so
	// it takes the same checked remote lock the protocol's own operations take. A
	// target whose exclusive kernel file lock cannot be established is refused before
	// any docker command runs, and the operator gets the typed prerequisite
	// instruction instead of a docker exit status.
	unlock, ok := h.acquireRemoteMutationLock(ctx, w, client, serverID, h.remoteMutationLockResource(ctx, client, serverID, req.Protocol))
	if !ok {
		return
	}
	defer unlock()

	if req.Protocol == models.ProtocolVLESS {
		defer h.xrayMgr.BeginServerStatusMutation(server)()
	}

	// The verb is allowlisted above, including the legacy restart default.
	command := fmt.Sprintf("docker %s %s", req.Action, ssh.EscapeShellArg(containerName))
	runOut, runStderr, runCode, runErr := client.RunSudoCommand(ctx, command)
	if runErr != nil || runCode != 0 {
		errMsg := strings.TrimSpace(runStderr)
		if errMsg == "" && runOut != "" {
			errMsg = strings.TrimSpace(runOut)
		}
		if runErr != nil {
			if errMsg != "" {
				errMsg += ": " + runErr.Error()
			} else {
				errMsg = runErr.Error()
			}
		}
		h.JSONError(w, http.StatusInternalServerError, "operation_failed", fmt.Sprintf("Failed to %s container %s (code %d): %s", req.Action, containerName, runCode, errMsg))
		return
	}

	h.audit(r, "server.container_toggle", map[string]any{"server_id": serverID, "protocol": req.Protocol, "action": req.Action})
	h.JSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"state":  req.Action,
	})
}

// protocolStatusUnknownKey marks a protocol whose container state could not be
// measured. It is a protocol-scoped fact, not an absence: the entry carries no
// container_running value, so no consumer can read the failure as "not
// running", and the page can say the state is unknown instead of leaving the
// previous card on screen as if it were current.
const protocolStatusUnknownKey = "status_unknown"

// dockerAbsentProtocolStatus is the protocol state reported on the explicit
// runtime-missing route: a settled privileged witness proved this host has no
// Docker runtime, so no managed Docker container can exist there. Only
// AWG/VLESS/Naive take this route; Telemt always answers from its own CLI. The
// map deliberately carries no container_exists field — this is a presentation
// fact for the current check, not an existence verdict for reconciliation.
func dockerAbsentProtocolStatus() map[string]any {
	return map[string]any{
		"container_running": false,
		"container_state":   models.ContainerStateAbsent,
	}
}

// recordProtocolStatus stores one protocol's ordinary manager measurement.
//
// Only the manager's own error-free, explicit answer is accepted. An error, an
// empty or partial map, or a running-list-only miss becomes the protocol-scoped
// unknown marker: the page then shows Unknown and withholds every action rather
// than claiming absence from data nobody measured. The manager error text is
// never forwarded because it can carry remote command output to the browser.
func recordProtocolStatus(statuses map[string]any, proto string, read func() (map[string]any, error)) {
	status, err := read()
	if err != nil || !protocolStatusAnswered(proto, status) {
		statuses[proto] = map[string]any{protocolStatusUnknownKey: true}
		return
	}
	statuses[proto] = status
}

// protocolStatusAnswered reports whether a manager's error-free status carries
// the explicit state facts the check requires for that protocol. Valid status
// payloads keep their accompanying metadata.
func protocolStatusAnswered(proto string, status map[string]any) bool {
	if len(status) == 0 {
		return false
	}
	switch models.NormalizeProtocol(proto) {
	case models.ProtocolAWG, "telemt":
		return booleanStatusAnswered(status)
	case models.ProtocolVLESS, models.ProtocolNaive:
		return stateStatusAnswered(status)
	default:
		return false
	}
}

func booleanStatusAnswered(status map[string]any) bool {
	exists, ok := status["container_exists"].(bool)
	if !ok {
		return false
	}
	running, ok := status["container_running"].(bool)
	if !ok {
		return false
	}
	return !running || exists
}

func stateStatusAnswered(status map[string]any) bool {
	state, ok := status["container_state"].(string)
	if !ok {
		return false
	}
	running, ok := status["container_running"].(bool)
	if !ok {
		return false
	}
	switch state {
	case models.ContainerStateRunning:
		return running
	case models.ContainerStateStopped, models.ContainerStateAbsent:
		return !running
	default:
		return false
	}
}

// queryProtocolsStatus queries remote managers for protocol container status.
//
// runtimeMissing is the settled privileged fresh-host witness for this check.
// On that route the three Docker managers report the explicit absent state
// without running their inventory; Telemt always answers from its own managed
// CLI lookup, and every other manager read is accepted only as its explicit
// error-free answer or the protocol-scoped unknown marker.
//
// A protocol whose measurement failed is reported as unknown rather than
// omitted. Omitting it made the server page skip that card, so a failed
// recheck left the last green Running badge and its controls on screen; the
// unknown marker is the protocol-scoped outcome the page renders instead.
func (h *Handlers) queryProtocolsStatus(ctx context.Context, server *models.Server, runtimeMissing bool) map[string]any {
	protocolsStatus := make(map[string]any)
	if h.awgMgr != nil {
		if runtimeMissing {
			protocolsStatus["awg"] = dockerAbsentProtocolStatus()
		} else {
			recordProtocolStatus(protocolsStatus, "awg", func() (map[string]any, error) {
				return h.awgMgr.GetServerStatus(ctx, server)
			})
		}
	}
	if h.mtproxylMgr != nil {
		recordProtocolStatus(protocolsStatus, "telemt", func() (map[string]any, error) {
			return h.mtproxylMgr.GetServerStatus(ctx, server)
		})
	}
	if h.xrayMgr != nil {
		if runtimeMissing {
			protocolsStatus["vless"] = dockerAbsentProtocolStatus()
		} else {
			recordProtocolStatus(protocolsStatus, "vless", func() (map[string]any, error) {
				return h.xrayMgr.GetFreshServerStatus(ctx, server)
			})
		}
	}
	if h.naiveMgr != nil {
		if runtimeMissing {
			protocolsStatus["naive"] = dockerAbsentProtocolStatus()
		} else {
			recordProtocolStatus(protocolsStatus, "naive", func() (map[string]any, error) {
				return h.naiveMgr.GetServerStatus(ctx, server)
			})
		}
	}
	return protocolsStatus
}

// finalizeServerCheck accepts the protocol results for both SQLite and the
// response under one publication reservation. Once selected, the response can
// be sent without making a lifecycle writer wait on the client connection.
func (h *Handlers) finalizeServerCheck(
	ctx context.Context,
	server *models.Server,
	observation xray.ServerStatusSnapshot,
	response models.ServerCheckResponse,
) models.ServerCheckResponse {
	release := observation.BeginPublication()
	if release == nil {
		// The server epoch covers host-wide operations too. Do not let any
		// part of the superseded check imply absence or offer controls.
		for proto := range response.Protocols {
			response.Protocols[proto] = map[string]any{protocolStatusUnknownKey: true}
		}
		return response
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = h.db.UpdateServerReachability(ctx, server.ID, models.ReachabilityOnline)
	if syncDiscoveredProtocols(server, response.Protocols) {
		if err := h.db.UpdateServerProtocols(ctx, server.ID, server.Protocols); err != nil {
			slog.Warn("ServerCheckHandler: failed to persist detected protocols", "server_id", server.ID, "err", err)
		}
	}
	return response
}

// syncDiscoveredProtocols updates server.Protocols with running protocol configurations.
func syncDiscoveredProtocols(server *models.Server, protocolsStatus map[string]any) bool {
	if server.Protocols == nil {
		server.Protocols = make(map[string]any)
	}
	updated := false

	for proto, stAny := range protocolsStatus {
		st, ok := stAny.(map[string]any)
		if !ok {
			continue
		}
		if running, _ := st["container_running"].(bool); !running {
			continue
		}

		protoMap, _ := server.Protocols[proto].(map[string]any)
		if protoMap == nil {
			protoMap = make(map[string]any)
		}
		protoMap["installed"] = true

		if pVal, ok := st["port"]; ok && pVal != nil && fmt.Sprint(pVal) != "" {
			if pInt, err := strconv.Atoi(fmt.Sprint(pVal)); err == nil && pInt > 0 {
				protoMap["port"] = pInt
			} else {
				protoMap["port"] = pVal
			}
		}
		if pubKey, ok := st["public_key"].(string); ok && pubKey != "" {
			protoMap["public_key"] = pubKey
		}
		if psk, ok := st["psk"].(string); ok && psk != "" {
			protoMap["psk"] = psk
		}
		if awgParams, ok := st["awg_params"]; ok && awgParams != nil {
			protoMap["awg_params"] = awgParams
		}
		if clientsCount, ok := st["clients_count"]; ok && clientsCount != nil {
			protoMap["clients_count"] = clientsCount
		}
		if dnsIP, ok := st["dns_ip"].(string); ok && dnsIP != "" {
			protoMap["dns_ip"] = dnsIP
		}

		server.Protocols[proto] = protoMap
		updated = true
	}

	return updated
}

// teardownAdminProtocols uninstalls the Admin-managed (VLESS/Naive) protocols
// installed on a server ahead of its deletion, so no remote container or client
// credential outlives the records. When force is false, it returns false (keeping records
// intact) and writes HTTP 409 if remote host is unreachable, or HTTP 500 on other errors.
// When force is true, it attempts uninstallation with a bounded timeout, logging any failures
// and continuing deletion.
func (h *Handlers) teardownAdminProtocols(w http.ResponseWriter, r *http.Request, server *models.Server, force bool) bool {
	for proto := range server.Protocols {
		if norm := models.NormalizeProtocol(proto); (norm != models.ProtocolVLESS && norm != models.ProtocolNaive) || !isProtocolInstalled(server, proto) {
			continue
		}
		if session := h.GetSession(r); session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return false
		}
		mgr, err := h.GetProtocolManager(proto)
		if err != nil || mgr == nil {
			if force {
				slog.Warn("force delete: no protocol manager available to remove, ignoring", "server_id", server.ID, "protocol", proto, "error", err)
				continue
			}
			h.JSONError(w, http.StatusInternalServerError, "uninstall_failed", fmt.Sprintf("No protocol manager available to remove %s", proto))
			return false
		}
		if force {
			timeoutCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			err := mgr.Uninstall(timeoutCtx, server)
			cancel()
			if err != nil {
				slog.Warn("force delete: failed to uninstall protocol container, ignoring", "server_id", server.ID, "protocol", proto, "error", err)
			}
			continue
		}
		if err := mgr.Uninstall(r.Context(), server); err != nil {
			slog.Error("failed to uninstall protocol before server delete", "server_id", server.ID, "protocol", proto, "error", err)
			if isRemoteTeardownError(err) {
				h.JSONError(w, http.StatusConflict, "server_unreachable", "Remote server is unreachable: container cleanup failed. Use force delete to remove from panel.")
				return false
			}
			h.JSONError(w, http.StatusInternalServerError, "uninstall_failed", fmt.Sprintf("Failed to remove protocol container: %v", err))
			return false
		}
	}
	return true
}

// isRemoteTeardownError returns true if err represents a network unreachability,
// dial timeout, connection refusal, SSH handshake failure, or authentication failure
// indicating that the remote host cannot be reached or logged into for container teardown.
func isRemoteTeardownError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var sysErr syscall.Errno
	if errors.As(err, &sysErr) {
		if sysErr == syscall.ECONNREFUSED ||
			sysErr == syscall.ETIMEDOUT ||
			sysErr == syscall.EHOSTUNREACH ||
			sysErr == syscall.ENETUNREACH {
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	patterns := []string{
		"i/o timeout",
		"connection refused",
		"no route to host",
		"network is unreachable",
		"failed to dial",
		"unable to authenticate",
		"handshake failed",
		"permission denied",
		"auth failed",
	}
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// isNetworkOrDialError is an alias for isRemoteTeardownError for backwards compatibility.
func isNetworkOrDialError(err error) bool {
	return isRemoteTeardownError(err)
}
