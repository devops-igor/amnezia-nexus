package xray

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel/vless"
)

const (
	XrayContainerName = "amnezia-xray"
	XrayConfigDir     = "/opt/amnezia/xray"
	XrayConfigPath    = "/opt/amnezia/xray/config.json"

	// Pinned engine image tags and digests for reproducible deployments.
	XrayLegacyVersion = "1.8.24"
	XrayLegacyDigest  = "sha256:6b3ef1780d4be55c1bc4848232a90272d31c28cc3d0de1f2a50a56f48993be9d"
	XrayLegacyImage   = "ghcr.io/xtls/xray-core:1.8.24@sha256:6b3ef1780d4be55c1bc4848232a90272d31c28cc3d0de1f2a50a56f48993be9d"

	// XrayModernPQ* pins the supported Post-Quantum engine release.
	// v26.10.29 was retracted by upstream (GHCR manifest + GitHub release deleted after an
	// IPv4 MPTCP local-privilege-escalation advisory); v26.10.31 supersedes it explicitly.
	// Revalidate this digest against the registry before changing it: the tag alone is mutable
	// and upstream deletes retracted versions together with their digests.
	XrayModernPQVersion = "26.10.31"
	XrayModernPQDigest  = "sha256:ceabeac03a89d991d2a247361825c1d1d2e9c91cd5dc010f298c7dc0c2f325c9"
	XrayModernPQImage   = "ghcr.io/xtls/xray-core:26.10.31@sha256:ceabeac03a89d991d2a247361825c1d1d2e9c91cd5dc010f298c7dc0c2f325c9"

	// DefaultEngineProfile is the Legacy Compatibility Baseline (default for broad third-party client compatibility).
	DefaultEngineProfile = EngineProfileLegacy

	// XrayBaseImage remains for backward compatibility, pointing to the default legacy baseline image.
	XrayBaseImage = XrayLegacyImage
)

// EngineProfile represents the Xray-core deployment profile.
type EngineProfile string

const (
	EngineProfileLegacy   EngineProfile = "legacy"
	EngineProfileModernPQ EngineProfile = "modern_pq"
)

// EngineProfileInfo encapsulates pinned metadata for an Xray engine profile.
type EngineProfileInfo struct {
	Name        EngineProfile `json:"name"`
	Version     string        `json:"version"`
	ImageDigest string        `json:"image_digest"`
	Image       string        `json:"image"`
	Description string        `json:"description"`
}

// SupportedEngineProfiles holds verified, pinned profiles.
var SupportedEngineProfiles = map[EngineProfile]EngineProfileInfo{
	EngineProfileLegacy: {
		Name:        EngineProfileLegacy,
		Version:     XrayLegacyVersion,
		ImageDigest: XrayLegacyDigest,
		Image:       XrayLegacyImage,
		Description: "Legacy Compatibility Baseline (v1.8.24) — broad third-party client compatibility",
	},
	EngineProfileModernPQ: {
		Name:        EngineProfileModernPQ,
		Version:     XrayModernPQVersion,
		ImageDigest: XrayModernPQDigest,
		Image:       XrayModernPQImage,
		Description: "Modern PQ (v26.10.31) — Post-Quantum REALITY (X25519MLKEM768)",
	},
}

// ResolveEngineProfile normalizes user input into a known EngineProfileInfo.
//
// It maps a *requested* profile to the currently pinned engine, so it never reports what is
// deployed — installed/running versions are read from server metadata instead.
//
// "26.10.29" remains an accepted alias for the modern_pq profile on purpose: operator-saved
// configuration and server metadata may carry that string, and resolveInstallProfileParam feeds
// it back here on every reinstall/AddClient. The version is withdrawn upstream, so the alias is
// compatibility for the *selector* only — it resolves to the current pinned release
// (XrayModernPQVersion), i.e. selecting it deploys the supported image rather than a withdrawn
// one. It is not a claim that an already-deployed 26.10.29 was upgraded.
func ResolveEngineProfile(profileName string) (EngineProfileInfo, error) {
	norm := strings.ToLower(strings.TrimSpace(profileName))
	switch {
	case norm == "" || norm == "legacy" || norm == "legacy_baseline" || norm == "legacy compatibility baseline" || norm == "baseline" || norm == "1.8.24" || norm == "v1.8.24":
		return SupportedEngineProfiles[EngineProfileLegacy], nil
	// The 26.10.* prefixes cover both the current pin and the retracted 26.10.29 alias.
	case norm == "modern_pq" || norm == "modern" || norm == "pq" || norm == "26.10.29" || norm == "v26.10.29" || norm == "modern pq" || norm == "post_quantum" || norm == "post-quantum" || strings.HasPrefix(norm, "26.10.") || strings.HasPrefix(norm, "v26.10."):
		return SupportedEngineProfiles[EngineProfileModernPQ], nil
	default:
		return EngineProfileInfo{}, fmt.Errorf("unknown xray engine profile %q (supported: legacy, modern_pq)", profileName)
	}
}

// SSHProvider abstracts obtaining an SSHClient for a server.
type SSHProvider interface {
	Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error)
}

// VLESSProbeFunc is the function signature for probing a VLESS+REALITY endpoint.
type VLESSProbeFunc func(ctx context.Context, endpoint string, params models.VLESSRealityParams, timeout time.Duration) (int64, error)

// XrayManager implements manager.ProtocolManager for VLESS+REALITY via Xray-core.
//
//nolint:revive
type XrayManager struct {
	sshPool             SSHProvider
	containerCache      *xrayContainerCache
	serverLocks         *awg.ServerLockRegistry
	vlessProbeFn        VLESSProbeFunc
	vlessTrafficProbeFn VLESSProbeFunc
	targetRevalidator   TargetRevalidatorFn
	mu                  sync.Mutex
}

// NewXrayManager creates a new XrayManager instance.
func NewXrayManager(pool SSHProvider) *XrayManager {
	return &XrayManager{
		sshPool:             pool,
		containerCache:      newXrayContainerCache(),
		serverLocks:         awg.GlobalServerLocks(),
		vlessProbeFn:        vless.ProbeVLESSReality,
		vlessTrafficProbeFn: vless.ProbeVLESSTraffic,
	}
}

// NewXrayManagerWithServerLocks creates a new XrayManager with custom server locks for testing.
func NewXrayManagerWithServerLocks(pool SSHProvider, locks *awg.ServerLockRegistry) *XrayManager {
	return &XrayManager{
		sshPool:        pool,
		containerCache: newXrayContainerCache(),
		serverLocks:    locks,
	}
}

// SSHProvider returns the underlying SSHProvider.
func (m *XrayManager) SSHProvider() SSHProvider {
	return m.sshPool
}

// SetVLESSProbeFunc configures an optional authenticated handshake probe function for container readiness checks.
// When set, it also clears any configured traffic probe function so test mocks apply cleanly across both probe modes.
func (m *XrayManager) SetVLESSProbeFunc(fn VLESSProbeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vlessProbeFn = fn
	m.vlessTrafficProbeFn = nil
}

// SetVLESSTrafficProbeFunc configures an optional application-level VLESS traffic probe function for upgrade readiness checks.
func (m *XrayManager) SetVLESSTrafficProbeFunc(fn VLESSProbeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vlessTrafficProbeFn = fn
}

// SetTargetRevalidator configures the deployment-equivalent revalidation run
// before an Xray configuration change. Nil restores the SSH-backed default.
func (m *XrayManager) SetTargetRevalidator(fn TargetRevalidatorFn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targetRevalidator = fn
}

// recentClients is package-level so every manager instance (HTTP handlers, reconciler,
// orchestrator) sees clients created by any other instance during the creation grace window.
var (
	recentMu      sync.Mutex
	recentClients = make(map[string]time.Time)
)

func (m *XrayManager) recordClientCreation(clientID string, createdAt time.Time) {
	recentMu.Lock()
	defer recentMu.Unlock()
	recentClients[clientID] = createdAt
}

func (m *XrayManager) recentClientCreation(clientID string) (time.Time, bool) {
	recentMu.Lock()
	defer recentMu.Unlock()

	now := time.Now().UTC()
	for id, createdAt := range recentClients {
		if now.Sub(createdAt) >= 10*time.Minute {
			delete(recentClients, id)
		}
	}
	createdAt, ok := recentClients[clientID]
	return createdAt, ok && now.Sub(createdAt) < 5*time.Minute
}

// Protocol returns the canonical protocol identifier for VLESS.
func (m *XrayManager) Protocol() string {
	return models.ProtocolVLESS
}

func (m *XrayManager) getSSHClient(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	if server == nil {
		return nil, errors.New("server cannot be nil")
	}
	if m.sshPool == nil {
		return nil, errors.New("ssh pool is not configured")
	}
	return m.sshPool.Get(ctx, server)
}

// lockServer admits every Xray lifecycle writer, including configuration and
// client changes that restart the container. Retire status only after admission.
func (m *XrayManager) lockServer(ctx context.Context, client ssh.SSHClient, server *models.Server) (func(), error) {
	serverID := server.ID
	var localUnlock func()
	if m.serverLocks != nil {
		mu := m.serverLocks.GetLock(serverID)
		mu.Lock()
		localUnlock = mu.Unlock
	} else {
		m.mu.Lock()
		localUnlock = m.mu.Unlock
	}

	remoteUnlock, err := awg.AcquireRemoteServerLock(ctx, client, fmt.Sprintf("server_%d", serverID))
	if err != nil {
		localUnlock()
		return nil, fmt.Errorf("acquire remote lock on server %d: %w", serverID, err)
	}

	finishStatusMutation := m.BeginServerStatusMutation(server)
	return func() {
		defer localUnlock()
		finishStatusMutation()
		remoteUnlock()
	}, nil
}

// GetServerStatus returns the runtime status of the xray container.
//
// A probe that cannot be completed is reported as an error, never as an absent
// container. "docker ps failed" means the panel does not know the container's
// state, while `container_running: false` asserts that it is not running, and
// the callers act on that assertion: reconciliation deletes a protocol it
// believes absent, and the server check surfaces the value to the UI. The
// failed observation is therefore not cached either, so the unknown cannot
// outlive the request as a guessed false.
//
// A running-list miss proves only "not running": the named container may exist
// and be stopped after ordinary maintenance. The miss is therefore followed by
// an all-container existence query, and the result is reported as
// container_state (running/stopped/absent) so the page can offer Start for a
// stopped installation instead of Install for a missing one. The fact is
// deliberately not reported as `container_exists`: reconciliation removes a
// protocol on an explicit existence=false, and this status read is not the
// place that decides to arm that deletion.
func (m *XrayManager) GetServerStatus(ctx context.Context, server *models.Server) (map[string]any, error) {
	return m.getServerStatus(ctx, server, false)
}

// GetFreshServerStatus measures the host for an explicit check instead of
// replaying the negative observation allowed for background consumers.
func (m *XrayManager) GetFreshServerStatus(ctx context.Context, server *models.Server) (map[string]any, error) {
	return m.getServerStatus(ctx, server, true)
}

func (m *XrayManager) getServerStatus(ctx context.Context, server *models.Server, fresh bool) (map[string]any, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}
	key := xrayStatusKey(server)
	epoch, cached, err := m.containerCache.read(key, fresh)
	if err != nil {
		return nil, err
	}
	if cached != "" {
		return xrayRuntimeStatus(cached), nil
	}

	state, err := probeXrayContainerState(ctx, client)
	if err != nil {
		return nil, err
	}
	status := xrayRuntimeStatus(state)
	if state == models.ContainerStateRunning {
		applyXrayConfigStatus(ctx, client, status)
		applyXrayEngineStatus(ctx, client, status)
	}
	if err := m.containerCache.publish(key, epoch, state); err != nil {
		return nil, err
	}
	return status, nil
}

func xrayRuntimeStatus(state string) map[string]any {
	return map[string]any{"container_running": state == models.ContainerStateRunning, "container_state": state}
}

func probeXrayContainerState(ctx context.Context, client ssh.SSHClient) (string, error) {
	cmd := fmt.Sprintf("docker ps --filter name=^%s$ --format '{{.Names}}'", ssh.EscapeShellArg(XrayContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("check %s container state: %w", XrayContainerName, err)
	}
	if code != 0 {
		return "", fmt.Errorf("check %s container state (docker ps exit %d): %s", XrayContainerName, code, strings.TrimSpace(errOut))
	}
	if strings.Contains(strings.TrimSpace(out), XrayContainerName) {
		return models.ContainerStateRunning, nil
	}
	// A running-list miss proves neither absence nor stopped existence.
	exists, err := xrayContainerExists(ctx, client)
	if err != nil {
		return "", err
	}
	return models.ContainerStateFor(exists, false), nil
}

// BeginServerStatusMutation retires earlier measurements and temporarily
// refuses new ones. Call the returned release once on every outcome, including
// a failed or missing reply: the host may already have applied the command.
func (m *XrayManager) BeginServerStatusMutation(server *models.Server) func() {
	if m == nil || m.containerCache == nil {
		return func() {}
	}
	return m.containerCache.beginMutation(xrayStatusKey(server))
}

// InvalidateServerStatus retires this server's observation without holding an
// active mutation open.
func (m *XrayManager) InvalidateServerStatus(server *models.Server) {
	finish := m.BeginServerStatusMutation(server)
	finish()
}

// xrayContainerExists reports whether the named container exists at all,
// including a stopped one. An unanswerable query is an error: a failed read
// proves neither existence nor absence.
func xrayContainerExists(ctx context.Context, client ssh.SSHClient) (bool, error) {
	cmd := fmt.Sprintf("docker ps -a --filter name=^%s$ --format '{{.Names}}'", ssh.EscapeShellArg(XrayContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return false, fmt.Errorf("check %s container existence: %w", XrayContainerName, err)
	}
	if code != 0 {
		return false, fmt.Errorf("check %s container existence (docker ps -a exit %d): %s", XrayContainerName, code, strings.TrimSpace(errOut))
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == XrayContainerName {
			return true, nil
		}
	}
	return false, nil
}

// applyXrayConfigStatus fills the configuration-derived fields of a running
// container's status from the deployed config.json.
//
// The container state is already known, so an unreadable or unparsable
// configuration only omits these descriptive fields; it never turns a
// known-running container into an error status.
func applyXrayConfigStatus(ctx context.Context, client ssh.SSHClient, status map[string]any) {
	cfgBytes, err := client.DownloadFile(ctx, XrayConfigPath)
	if err != nil {
		return
	}
	cfg, err := ParseXrayConfig(cfgBytes)
	if err != nil || len(cfg.Inbounds) == 0 {
		return
	}

	inbound := cfg.Inbounds[0]
	status["port"] = inbound.Port
	status["clients_count"] = len(inbound.Settings.Clients)
	if names := inbound.StreamSettings.RealitySettings.ServerNames; len(names) > 0 {
		status["server_name"] = names[0]
	}
	if shortIDs := inbound.StreamSettings.RealitySettings.ShortIDs; len(shortIDs) > 0 {
		status["short_id"] = shortIDs[0]
	}
	if pubKey, err := DerivePublicKey(inbound.StreamSettings.RealitySettings.PrivateKey); err == nil {
		status["public_key"] = pubKey
	}
}

// applyXrayEngineStatus fills the engine fields of a running container's status
// from the container's image and the engine's own version output.
//
// Both reads are best-effort for the same reason as the configuration fields:
// the container state is already known, so a missing detail is omitted rather
// than reported as a failure.
func applyXrayEngineStatus(ctx context.Context, client ssh.SSHClient, status map[string]any) {
	imgCmd := fmt.Sprintf("docker inspect -f '{{.Config.Image}}' %s 2>/dev/null", ssh.EscapeShellArg(XrayContainerName))
	if imgOut, _, code, err := client.RunSudoCommand(ctx, imgCmd); err == nil && code == 0 {
		if image := strings.TrimSpace(imgOut); image != "" {
			status["engine_image"] = image
		}
	}

	verCmd := fmt.Sprintf("docker exec %s xray version 2>/dev/null", ssh.EscapeShellArg(XrayContainerName))
	if verOut, _, code, err := client.RunSudoCommand(ctx, verCmd); err == nil && code == 0 {
		if fields := strings.Fields(verOut); len(fields) >= 2 && strings.EqualFold(fields[0], "Xray") {
			status["running_engine_version"] = fields[1]
		}
	}
}
