package naive

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	NaiveContainerName = "amnezia-caddy"
	NaiveConfigDir     = "/opt/amnezia/caddy"
	NaiveWWWDir        = "/opt/amnezia/caddy/www"
	NaiveHTMLDir       = NaiveWWWDir
	NaiveCaddyfilePath = "/opt/amnezia/caddy/Caddyfile"
	NaiveDataVolume    = "amnezia-caddy-data"

	// NaiveImageRepository is the published multi-arch image that ships Caddy
	// with the NaiveProxy forward_proxy handler already compiled in. The panel
	// pulls it instead of compiling Caddy on the target host (issue #680).
	NaiveImageRepository = "ghcr.io/devops-igor/amnezia-nexus/naive-caddy"
	// NaiveImageDigest pins one immutable multi-arch index. A digest is
	// content-addressed, so a registry cannot serve different bytes under it,
	// and the registry keeps it after later rebuilds: upgrading is a deliberate
	// commit, not a side effect of merging.
	NaiveImageDigest = "sha256:ab6937fe85289ff6ddc85f055b088bec43c0bfd2af140eec2f9c41829d8bdc4d"
	// NaiveImageRef is the exact reference the installer pulls and runs.
	NaiveImageRef = NaiveImageRepository + "@" + NaiveImageDigest
	// NaiveForwardProxyCommit is the klzgrad/forwardproxy commit baked into that
	// image. It is repeated here so a test can check it against the Dockerfile:
	// moving the image without moving the metadata is what makes a freshly
	// installed server report an update it does not need.
	NaiveForwardProxyCommit = "e747854e78743dba85c039b38ed185fb11d93667"
	// NaiveForwardProxyVersion is the upstream release tag of that commit and is
	// what the installer stores as plugin_version. server_engine_status compares
	// it against the latest upstream release to compute UpdateAvailable, so it
	// must move with NaiveImageDigest, not lag behind it.
	NaiveForwardProxyVersion = "v2.11.7-naive2"
)

// Decoy website theme identifiers.
const (
	DecoyThemeMinecraft      = "minecraft"
	DecoyThemeCreativeStudio = "creative-studio"
	DecoyThemeJetpackDash    = "jetpack-dash"
	DecoyThemeDefault        = "default"
)

//go:embed assets/decoy/minecraft/index.html
var minecraftDecoyHTML []byte

//go:embed assets/decoy/creative-studio/index.html
var creativeStudioDecoyHTML []byte

//go:embed assets/decoy/jetpack-dash/index.html
var jetpackDashDecoyHTML []byte

// GetDecoyHTML returns the static HTML content for the specified decoy theme.
// It returns the Creative Studio asset for "creative-studio" (or "portfolio"),
// the Jetpack Dash asset for "jetpack-dash" (or "jetpack", "dash"),
// and falls back to the Minecraft Community asset for "minecraft", "voxelnet",
// "default", or any empty/unknown theme.
func GetDecoyHTML(theme string) []byte {
	switch strings.ToLower(strings.TrimSpace(theme)) {
	case DecoyThemeCreativeStudio, "portfolio":
		return creativeStudioDecoyHTML
	case DecoyThemeJetpackDash, "jetpack", "dash":
		return jetpackDashDecoyHTML
	case DecoyThemeMinecraft, "voxelnet", DecoyThemeDefault:
		return minecraftDecoyHTML
	default:
		return minecraftDecoyHTML
	}
}

// SSHProvider abstracts obtaining an SSHClient for a server.
type SSHProvider interface {
	Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error)
}

// DNSLookupFunc abstracts DNS resolution for pre-flight domain validation.
type DNSLookupFunc func(ctx context.Context, host string) ([]net.IP, error)

// NaiveManager implements manager.ProtocolManager for NaiveProxy via Caddy forward_proxy.
//
//nolint:revive
type NaiveManager struct {
	sshPool     SSHProvider
	serverLocks *awg.ServerLockRegistry
	mu          sync.Mutex
	dnsLookup   DNSLookupFunc
}

// SetDNSLookup sets a custom DNS lookup function for pre-flight domain validation (used in tests).
func (m *NaiveManager) SetDNSLookup(fn DNSLookupFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dnsLookup = fn
}

func (m *NaiveManager) getDNSLookup() DNSLookupFunc {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsLookup
}

// SSHProvider returns the underlying SSHProvider.
func (m *NaiveManager) SSHProvider() SSHProvider {
	return m.sshPool
}

// NewNaiveManager creates a new NaiveManager instance.
func NewNaiveManager(pool SSHProvider) *NaiveManager {
	return &NaiveManager{
		sshPool:     pool,
		serverLocks: awg.GlobalServerLocks(),
	}
}

// NewNaiveManagerWithServerLocks creates a new NaiveManager with custom server locks for testing.
func NewNaiveManagerWithServerLocks(pool SSHProvider, locks *awg.ServerLockRegistry) *NaiveManager {
	return &NaiveManager{
		sshPool:     pool,
		serverLocks: locks,
	}
}

// recentClients is package-level so every manager instance (HTTP handlers, reconciler,
// orchestrator) sees clients created by any other instance during the creation grace window.
var (
	recentMu      sync.Mutex
	recentClients = make(map[string]time.Time)
)

func (m *NaiveManager) recordClientCreation(clientID string, createdAt time.Time) {
	recentMu.Lock()
	defer recentMu.Unlock()
	recentClients[clientID] = createdAt
}

func (m *NaiveManager) recentClientCreation(clientID string) (time.Time, bool) {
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

// Protocol returns the canonical protocol identifier for NaiveProxy.
func (m *NaiveManager) Protocol() string {
	return models.ProtocolNaive
}

func (m *NaiveManager) getSSHClient(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	if server == nil {
		return nil, errors.New("server cannot be nil")
	}
	if m.sshPool == nil {
		return nil, errors.New("ssh pool is not configured")
	}
	return m.sshPool.Get(ctx, server)
}

func (m *NaiveManager) lockServer(ctx context.Context, client ssh.SSHClient, serverID int64) (func(), error) {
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

	return func() {
		defer localUnlock()
		remoteUnlock()
	}, nil
}

// GetServerStatus returns the runtime status of the caddy container.
//
// A probe that cannot be completed is reported as an error, never as an absent
// container: "docker ps failed" means the panel does not know the container's
// state, while `container_running: false` asserts that it is not running, and
// the callers act on that assertion. Reconciliation would delete a protocol it
// believes absent and the server check surfaces the value to the UI, so an
// unanswerable probe must not be turned into that answer.
//
// A running-list miss proves only "not running", so it is followed by an
// all-container existence query and reported as container_state
// (running/stopped/absent): a stopped installation is offered Start, and only
// an observed absence is offered Install. The fact is deliberately not
// reported as `container_exists`, because reconciliation removes a protocol on
// an explicit existence=false and this status read is not the place that
// decides to arm that deletion.
func (m *NaiveManager) GetServerStatus(ctx context.Context, server *models.Server) (map[string]any, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}

	cmd := fmt.Sprintf("docker ps --filter name=^%s$ --format '{{.Names}}'", ssh.EscapeShellArg(NaiveContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("check %s container state: %w", NaiveContainerName, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("check %s container state (docker ps exit %d): %s", NaiveContainerName, code, strings.TrimSpace(errOut))
	}

	if !strings.Contains(strings.TrimSpace(out), NaiveContainerName) {
		// Not running. Ask the all-container inventory whether it still exists,
		// so an ordinary stop is not reported as a missing installation.
		exists, err := naiveContainerExists(ctx, client)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"container_running": false,
			"container_state":   models.ContainerStateFor(exists, false),
		}, nil
	}

	status := map[string]any{
		"container_running": true,
		"container_state":   models.ContainerStateRunning,
	}

	applyNaiveCaddyfileStatus(ctx, client, status)

	return status, nil
}

// applyNaiveCaddyfileStatus fills the configuration-derived fields of a running
// container's status from the deployed Caddyfile.
//
// The container state is already known, so an unreadable or unparsable
// configuration only omits these descriptive fields; it never turns a
// known-running container into an error status or an absent one.
func applyNaiveCaddyfileStatus(ctx context.Context, client ssh.SSHClient, status map[string]any) {
	caddyfileBytes, err := client.DownloadFile(ctx, NaiveCaddyfilePath)
	if err != nil {
		return
	}
	domain, port, clients, err := ParseCaddyfile(string(caddyfileBytes))
	if err != nil {
		return
	}
	status["port"] = port
	status["clients_count"] = len(clients)
	if domain != "" {
		status["domain"] = domain
	}
}

// naiveContainerExists reports whether the named container exists at all,
// including a stopped one. An unanswerable query is an error: a failed read
// proves neither existence nor absence.
func naiveContainerExists(ctx context.Context, client ssh.SSHClient) (bool, error) {
	cmd := fmt.Sprintf("docker ps -a --filter name=^%s$ --format '{{.Names}}'", ssh.EscapeShellArg(NaiveContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return false, fmt.Errorf("check %s container existence: %w", NaiveContainerName, err)
	}
	if code != 0 {
		return false, fmt.Errorf("check %s container existence (docker ps -a exit %d): %s", NaiveContainerName, code, strings.TrimSpace(errOut))
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == NaiveContainerName {
			return true, nil
		}
	}
	return false, nil
}
