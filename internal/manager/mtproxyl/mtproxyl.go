package mtproxyl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/service/orchestrator"
)

var _ orchestrator.TelemtQuotaManager = (*MTProxyLManager)(nil)

const (
	DefaultCLIPath = "/usr/local/bin/mtproxyl"
	// coreCLIPath is the installed CLI script the launcher symlink points at.
	// The launcher can go missing (host restore, manual cleanup) while the
	// installed CLI and the node's persisted service state remain.
	coreCLIPath = "/opt/mtproxyl/mtproxyl.sh"
	// #nosec G101
	DefaultSecretsPath  = "/opt/mtproxyl/secrets.conf"
	DefaultSettingsPath = "/opt/mtproxyl/settings.conf"
	trailingLinkCutset  = ".,;:!?'\"`()[]{}<>\r\n\t "

	installScriptURL  = "https://raw.githubusercontent.com/Liafanx/MTProxyL/main/install.sh"
	installScriptPath = "/tmp/mtproxyl-install.sh"

	// telemtReadyAttempts and telemtReadyInterval bound the readiness wait
	// after `mtproxyl start`: a failed bind must not be published as a
	// successful install, and the wait must stay short.
	telemtReadyAttempts = 3
	telemtReadyInterval = time.Second
)

var (
	usernameSanitizeRegex = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	ansiRegex             = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]|\x1b\].*?(\x07|\x1b\\)|\x1b[@-Z\\-_]`)
	tgLinkRegex           = regexp.MustCompile(`tg://proxy\?[a-zA-Z0-9_.~%&=-]+`)
)

// extractTGLink strips ANSI escape sequences, extracts the tg:// URL, and trims trailing artifacts.
func extractTGLink(output string) string {
	cleaned := ansiRegex.ReplaceAllString(output, "")
	match := tgLinkRegex.FindString(cleaned)
	if match == "" {
		return ""
	}
	return strings.TrimRight(match, trailingLinkCutset)
}

// SSHProvider abstracts obtaining an SSHClient for a server.
type SSHProvider interface {
	Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error)
}

// MTProxyLManager implements manager.ProtocolManager for MTProxyL (telemt).
//
//nolint:revive
type MTProxyLManager struct {
	sshPool     SSHProvider
	secretsFile *SecretsFile
	mu          sync.Mutex
}

// NewMTProxyLManager creates a new MTProxyLManager instance.
func NewMTProxyLManager(pool SSHProvider) *MTProxyLManager {
	return &MTProxyLManager{
		sshPool:     pool,
		secretsFile: NewSecretsFile(),
	}
}

func (m *MTProxyLManager) Protocol() string {
	return "telemt"
}

func (m *MTProxyLManager) getSSHClient(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	if server == nil {
		return nil, errors.New("server cannot be nil")
	}
	if m.sshPool == nil {
		return nil, errors.New("ssh pool is not configured")
	}
	return m.sshPool.Get(ctx, server)
}

// installFetchCommand returns the single privileged shell command that selects
// a downloader and fetches the upstream install script to installScriptPath.
// Selection and download run in the same shell so the tool found by the lookup
// is the tool invoked: sudo's secure_path differs from the SSH login shell, so
// a lookup from a separate unprivileged command can see a different PATH than
// the fetch. wget stays preferred when present (existing hosts already use
// it); curl is used when wget is absent; when neither is present the shell
// writes a message naming both tools and exits non-zero without downloading.
func installFetchCommand() string {
	return fmt.Sprintf(
		`if command -v wget >/dev/null 2>&1; then wget -qO %[1]s %[2]s; `+
			`elif command -v curl >/dev/null 2>&1; then curl -fsSL -o %[1]s %[2]s; `+
			`else echo "neither wget nor curl is available on the server to download the install script" >&2; exit 1; fi`,
		installScriptPath, installScriptURL)
}

// installScriptCommand returns the privileged command that installs MTProxyL
// non-interactively. The upstream install script execs `mtproxyl` with no
// command when it receives no arguments, which opens the interactive TUI and
// blocks a non-interactive SSH session forever; arguments after "--" are
// forwarded to `mtproxyl install`, whose argument parser installs and exits
// without prompting. This command runs only on a node with no existing
// installation state: its --force replaces persisted client credentials.
func installScriptCommand(port string) string {
	return fmt.Sprintf(
		"bash %s -- --mode manager --port %s --force",
		installScriptPath, ssh.EscapeShellArg(port))
}

// binaryPresence is the probe answer for one path on the managed node. Only
// the two settled tokens are accepted; a settled absence is what lets the
// installer initialize credentials.
type binaryPresence string

const (
	presencePresent binaryPresence = "present"
	presenceAbsent  binaryPresence = "absent"
)

// nodeInstallState is what a node holds before an install or repair: the
// launcher the manager invokes, the installed CLI script it points at, and the
// persisted service settings and client credentials.
type nodeInstallState struct {
	launcher binaryPresence
	core     binaryPresence
	settings binaryPresence
	secrets  binaryPresence
}

// stateProbePaths fixes the order of the installation state probe lines.
var stateProbePaths = []string{DefaultCLIPath, coreCLIPath, DefaultSettingsPath, DefaultSecretsPath}

// binaryStateProbeCommand reports whether the launcher, the installed CLI and
// the persisted settings and secrets exist, without reading any file content.
// It runs as root because the installation directory is not readable by the
// login user, and an unreadable entry must not be mistaken for an absent one:
// "other" and "unknown" are not settled answers.
func binaryStateProbeCommand() string {
	paths := make([]string, len(stateProbePaths))
	for i, p := range stateProbePaths {
		paths[i] = ssh.EscapeShellArg(p)
	}
	return fmt.Sprintf(`for p in %s; do d="${p%%/*}"; if [ -f "$p" ]; then s=present; elif [ -e "$p" ]; then s=other; elif [ -d "$d" ] && { [ ! -r "$d" ] || [ ! -x "$d" ]; }; then s=unknown; else s=absent; fi; echo "$p=$s"; done`, strings.Join(paths, " "))
}

// parseStateProbe accepts only the exact four probed lines in order with a
// settled token each. Anything else is unresolved and must not authorize a
// repair or an install.
func parseStateProbe(out string) (nodeInstallState, error) {
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\n")
	if len(lines) != len(stateProbePaths) {
		return nodeInstallState{}, errors.New("unrecognized MTProxyL installation state probe result")
	}
	presence := make([]binaryPresence, len(lines))
	for i, line := range lines {
		path, token, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !ok || path != stateProbePaths[i] {
			return nodeInstallState{}, errors.New("unrecognized MTProxyL installation state probe result")
		}
		switch binaryPresence(token) {
		case presencePresent, presenceAbsent:
			presence[i] = binaryPresence(token)
		default:
			return nodeInstallState{}, fmt.Errorf("unsettled MTProxyL installation state for %s: %q", path, token)
		}
	}
	return nodeInstallState{
		launcher: presence[0],
		core:     presence[1],
		settings: presence[2],
		secrets:  presence[3],
	}, nil
}

func probeNodeInstallState(ctx context.Context, client ssh.SSHClient) (nodeInstallState, error) {
	out, errOut, code, err := client.RunSudoCommand(ctx, binaryStateProbeCommand())
	if err != nil || code != 0 {
		return nodeInstallState{}, fmt.Errorf("failed to inspect MTProxyL installation state (code %d): %s, %w", code, errOut, err)
	}
	state, parseErr := parseStateProbe(out)
	if parseErr != nil {
		return nodeInstallState{}, parseErr
	}
	return state, nil
}

// restoreLauncher re-points the launcher symlink at the installed CLI script.
// It restores only the entry point: the node's settings, secrets and service
// data stay untouched.
func restoreLauncher(ctx context.Context, client ssh.SSHClient) error {
	cmd := fmt.Sprintf("ln -sf %s %s", ssh.EscapeShellArg(coreCLIPath), ssh.EscapeShellArg(DefaultCLIPath))
	if _, errOut, code, err := client.RunSudoCommand(ctx, cmd); err != nil || code != 0 {
		return fmt.Errorf("failed to restore MTProxyL launcher (code %d): %s, %w", code, errOut, err)
	}
	return nil
}

// runNonInteractiveInstall downloads and runs the upstream installer. It is
// only allowed on a node with no existing installation state because the
// downstream `install --force` replaces persisted client credentials.
func runNonInteractiveInstall(ctx context.Context, client ssh.SSHClient, port string) error {
	if _, errOut, code, err := client.RunSudoCommand(ctx, installFetchCommand()); err != nil || code != 0 {
		return fmt.Errorf("failed to download MTProxyL install script (code %d): %s, %w", code, errOut, err)
	}
	if _, errOut, code, err := client.RunSudoCommand(ctx, installScriptCommand(port)); err != nil || code != 0 {
		return fmt.Errorf("failed to install MTProxyL (code %d): %s, %w", code, errOut, err)
	}
	return nil
}

// ensureBinaryInstalled makes the mtproxyl launcher available. A missing
// launcher on a node that still holds an installation is repaired by restoring
// the launcher symlink alone; the upstream installer is reserved for a node
// with no installation state.
func ensureBinaryInstalled(ctx context.Context, client ssh.SSHClient, port string) error {
	state, err := probeNodeInstallState(ctx, client)
	if err != nil {
		return err
	}
	if state.launcher == presencePresent {
		return nil
	}
	if state.core == presencePresent {
		return restoreLauncher(ctx, client)
	}
	if state.settings == presencePresent || state.secrets == presencePresent {
		return errors.New("MTProxyL installation state exists but the installed CLI is missing; refusing to reinstall because it would replace existing client credentials")
	}
	return runNonInteractiveInstall(ctx, client, port)
}

// effectiveInstallPort resolves the port the install must use, applying the
// BunkerWeb 443 conflict rule before any remote step runs.
func effectiveInstallPort(ctx context.Context, client ssh.SSHClient, params map[string]any) string {
	port := "443"
	if p, ok := params["port"]; ok && fmt.Sprint(p) != "" {
		port = fmt.Sprint(p)
	}
	if port == "443" {
		bwOut, _, _, _ := client.RunCommand(ctx, "docker ps --filter name=^bunkerweb$ --format '{{.Names}}'")
		if strings.Contains(bwOut, "bunkerweb") {
			port = "18443"
		}
	}
	return port
}

// checkMTProxyLRunning requires the node's own status to report the effective
// port and the running state.
func checkMTProxyLRunning(ctx context.Context, client ssh.SSHClient, port string) error {
	status, err := queryMTProxyLStatus(ctx, client)
	if err != nil {
		return err
	}
	if status["status"] != "running" {
		return fmt.Errorf("status %v", status["status"])
	}
	if fmt.Sprint(status["port"]) != port {
		return fmt.Errorf("reported port %v, want %s", status["port"], port)
	}
	return nil
}

// waitForMTProxyLReady waits a bounded number of attempts for the service to
// report running on the effective port, so a failed bind is not returned as a
// successful install.
func waitForMTProxyLReady(ctx context.Context, client ssh.SSHClient, port string) error {
	var lastErr error
	for attempt := 1; attempt <= telemtReadyAttempts; attempt++ {
		err := checkMTProxyLRunning(ctx, client, port)
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt == telemtReadyAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("MTProxyL is not running on port %s: %w (last check: %v)", port, ctx.Err(), lastErr)
		case <-time.After(telemtReadyInterval):
		}
	}
	return fmt.Errorf("MTProxyL is not running on port %s: %w", port, lastErr)
}

// configureAndStartMTProxyL applies the effective port and optional FakeTLS
// domain, starts the service and waits for the effective port to report
// running. Each step's failure is returned so a failed install is never
// published as successful.
func configureAndStartMTProxyL(ctx context.Context, client ssh.SSHClient, port string, params map[string]any) error {
	if _, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s port %s", DefaultCLIPath, port)); err != nil || code != 0 {
		return fmt.Errorf("failed to set port %s (code %d): %s, %w", port, code, errOut, err)
	}
	if domain, ok := params["tls_domain"].(string); ok && domain != "" {
		if _, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s domain %s", DefaultCLIPath, domain)); err != nil || code != 0 {
			return fmt.Errorf("failed to set FakeTLS domain %s (code %d): %s, %w", domain, code, errOut, err)
		}
	}
	if _, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s start", DefaultCLIPath)); err != nil || code != 0 {
		return fmt.Errorf("failed to start MTProxyL (code %d): %s, %w", code, errOut, err)
	}
	return waitForMTProxyLReady(ctx, client, port)
}

// Install installs MTProxyL CLI if missing, sets port, FakeTLS domain, starts
// the service and confirms it is running on the effective port.
func (m *MTProxyLManager) Install(ctx context.Context, server *models.Server, params map[string]any) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	port := effectiveInstallPort(ctx, client, params)

	// 1. Ensure the launcher exists. A missing launcher on a node with
	// installation state is repaired without touching that state; the
	// non-interactive installer runs only on a node with no state.
	if err := ensureBinaryInstalled(ctx, client, port); err != nil {
		return err
	}

	// 2. Configure port and domain, start the service and require it running
	// on the effective port before reporting success.
	return configureAndStartMTProxyL(ctx, client, port, params)
}

// Uninstall stops the MTProxyL service.
func (m *MTProxyLManager) Uninstall(ctx context.Context, server *models.Server) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	_, _, _, _ = client.RunCommand(ctx, fmt.Sprintf("%s stop", DefaultCLIPath))
	return nil
}

// GetClients returns all registered clients from secrets.conf enriched with live traffic and connections.
func (m *MTProxyLManager) GetClients(ctx context.Context, server *models.Server) ([]map[string]any, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}

	out, _, code, err := client.RunCommand(ctx, fmt.Sprintf("cat %s 2>/dev/null", DefaultSecretsPath))
	if err != nil || code != 0 || strings.TrimSpace(out) == "" {
		return []map[string]any{}, nil
	}

	entries, err := m.secretsFile.Parse(out)
	if err != nil {
		return nil, err
	}

	trafficOut, _, _, _ := client.RunCommand(ctx, fmt.Sprintf("%s traffic 2>/dev/null", DefaultCLIPath))
	trafficStats, _ := ParseTraffic(trafficOut)

	connOut, _, _, _ := client.RunCommand(ctx, fmt.Sprintf("%s connections 2>/dev/null", DefaultCLIPath))
	conns, _ := ParseConnections(connOut)

	var results []map[string]any
	for _, e := range entries {
		var totalOctets int64
		var currentConns int

		if stat, ok := trafficStats[e.Label]; ok {
			totalOctets = stat.TotalBytes
		}
		if c, ok := conns[e.Label]; ok {
			currentConns = c
		}

		var quotaAny any
		if e.QuotaBytes > 0 {
			quotaAny = e.QuotaBytes
		}

		var expiryAny any
		if e.Expires != "" && e.Expires != "0" {
			expiryAny = e.Expires
		}

		var activeIPsAny any
		if e.MaxIPs > 0 {
			activeIPsAny = e.MaxIPs
		}

		userData := map[string]any{
			"clientName":          e.Label,
			"token":               e.Secret,
			"tg_link":             "",
			"total_octets":        totalOctets,
			"current_connections": currentConns,
			"active_ips":          activeIPsAny,
			"quota":               quotaAny,
			"expiry":              expiryAny,
		}

		results = append(results, map[string]any{
			"clientId":     e.Label,
			"clientName":   e.Label,
			"enabled":      e.Enabled,
			"creationDate": e.CreatedTS,
			"userData":     userData,
		})
	}

	return results, nil
}

// AddClient adds a new MTProxy secret and returns the tg:// connection link.
func (m *MTProxyLManager) AddClient(ctx context.Context, server *models.Server, clientParams map[string]any) (map[string]any, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rawName := "user"
	if n, ok := clientParams["name"]; ok && fmt.Sprint(n) != "" {
		rawName = fmt.Sprint(n)
	}

	// Sanitize username: [a-zA-Z0-9_-], max 32 chars
	username := usernameSanitizeRegex.ReplaceAllString(strings.ReplaceAll(rawName, " ", "_"), "")
	if username == "" {
		username = "user"
	}
	if len(username) > 32 {
		username = username[:32]
	}

	// Run secret add
	out, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s secret add %s", DefaultCLIPath, ssh.EscapeShellArg(username)))
	if err != nil || code != 0 {
		return nil, fmt.Errorf("failed to add secret (code %d): %s, %w", code, errOut, err)
	}

	// Format and apply limits if given
	var maxConns, maxIPs int
	var quotaBytes int64
	expires := "0"

	if v, ok := clientParams["telemt_quota"]; ok && v != nil {
		if q, err := strconv.ParseInt(fmt.Sprint(v), 10, 64); err == nil && q > 0 {
			quotaBytes = q
		}
	}
	if v, ok := clientParams["telemt_max_ips"]; ok && v != nil {
		if ips, err := strconv.Atoi(fmt.Sprint(v)); err == nil && ips > 0 {
			maxIPs = ips
		}
	}
	if v, ok := clientParams["telemt_expiry"]; ok && fmt.Sprint(v) != "" {
		expires = fmt.Sprint(v)
	}

	if maxIPs > 0 || quotaBytes > 0 || expires != "0" {
		limitCmd := fmt.Sprintf("%s secret setlimits %s %d %d %d %s", DefaultCLIPath, ssh.EscapeShellArg(username), maxConns, maxIPs, quotaBytes, ssh.EscapeShellArg(expires))
		_, _, _, _ = client.RunCommand(ctx, limitCmd)
	}

	// Extract tg:// link
	link := extractTGLink(out)
	if link == "" {
		linkOut, _, _, _ := client.RunCommand(ctx, fmt.Sprintf("%s secret link %s", DefaultCLIPath, ssh.EscapeShellArg(username)))
		link = extractTGLink(linkOut)
	}

	return map[string]any{
		"client_id": username,
		"config":    link,
		"vpn_link":  link,
	}, nil
}

// RemoveClient removes an MTProxy secret.
func (m *MTProxyLManager) RemoveClient(ctx context.Context, server *models.Server, clientID string) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	_, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s secret remove %s", DefaultCLIPath, ssh.EscapeShellArg(clientID)))
	if err != nil || code != 0 {
		return fmt.Errorf("failed to remove secret %s (code %d): %s, %w", clientID, code, errOut, err)
	}
	return nil
}

// GetClientConfig returns the tg:// connection link for a secret.
func (m *MTProxyLManager) GetClientConfig(ctx context.Context, server *models.Server, clientID string) (string, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return "", err
	}

	out, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s secret link %s", DefaultCLIPath, ssh.EscapeShellArg(clientID)))
	if err != nil || code != 0 {
		return "", fmt.Errorf("failed to get client config (code %d): %s, %w", code, errOut, err)
	}

	link := extractTGLink(out)
	return link, nil
}

// ToggleClient enables or disables a secret.
func (m *MTProxyLManager) ToggleClient(ctx context.Context, server *models.Server, clientID string, enable bool) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	action := "disable"
	if enable {
		action = "enable"
	}

	_, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s secret %s %s", DefaultCLIPath, ssh.EscapeShellArg(action), ssh.EscapeShellArg(clientID)))
	if err != nil || code != 0 {
		return fmt.Errorf("failed to %s secret %s (code %d): %s, %w", action, clientID, code, errOut, err)
	}
	return nil
}

// EditClient updates limits on an existing secret.
func (m *MTProxyLManager) EditClient(ctx context.Context, server *models.Server, clientID string, params map[string]any) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	var maxConns, maxIPs int
	var quotaBytes int64
	expires := "0"

	if v, ok := params["telemt_quota"]; ok && v != nil {
		if q, err := strconv.ParseInt(fmt.Sprint(v), 10, 64); err == nil {
			quotaBytes = q
		}
	}
	if v, ok := params["telemt_max_ips"]; ok && v != nil {
		if ips, err := strconv.Atoi(fmt.Sprint(v)); err == nil {
			maxIPs = ips
		}
	}
	if v, ok := params["telemt_expiry"]; ok && fmt.Sprint(v) != "" {
		expires = fmt.Sprint(v)
	}

	limitCmd := fmt.Sprintf("%s secret setlimits %s %d %d %d %s", DefaultCLIPath, ssh.EscapeShellArg(clientID), maxConns, maxIPs, quotaBytes, ssh.EscapeShellArg(expires))
	_, errOut, code, err := client.RunCommand(ctx, limitCmd)
	if err != nil || code != 0 {
		return fmt.Errorf("failed to update limits for %s (code %d): %s, %w", clientID, code, errOut, err)
	}
	return nil
}

// telemtBinaryPresent answers the managed-CLI presence lookup. Only an exact
// settled "not_found" or "found" is an answer; empty or unrecognized output is
// an error so the status caller reports the protocol unknown instead of absent.
func (m *MTProxyLManager) telemtBinaryPresent(ctx context.Context, client ssh.SSHClient) (bool, error) {
	outBin, errOutBin, codeBin, errBin := client.RunCommand(ctx, fmt.Sprintf("test -f %s && echo found || echo not_found", DefaultCLIPath))
	if errBin != nil || codeBin != 0 {
		return false, fmt.Errorf("failed to check mtproxyl binary (code %d): %s, %w", codeBin, errOutBin, errBin)
	}
	switch strings.TrimSpace(outBin) {
	case "not_found":
		return false, nil
	case "found":
		return true, nil
	default:
		return false, errors.New("unrecognized mtproxyl binary lookup result")
	}
}

// queryMTProxyLStatus reads and decodes `mtproxyl status --json`.
func queryMTProxyLStatus(ctx context.Context, client ssh.SSHClient) (map[string]any, error) {
	out, errOut, code, err := client.RunCommand(ctx, fmt.Sprintf("%s status --json", DefaultCLIPath))
	if err != nil || code != 0 {
		return nil, fmt.Errorf("mtproxyl status failed (code %d): %s, %w", code, errOut, err)
	}

	trimmedOut := strings.TrimSpace(out)
	if trimmedOut == "" {
		return nil, errors.New("empty output from mtproxyl status")
	}

	var statusData map[string]any
	if err := json.Unmarshal([]byte(trimmedOut), &statusData); err != nil {
		return nil, fmt.Errorf("failed to parse mtproxyl status JSON (%s): %w", trimmedOut, err)
	}
	return statusData, nil
}

// GetServerStatus queries `mtproxyl status --json` and secrets count.
func (m *MTProxyLManager) GetServerStatus(ctx context.Context, server *models.Server) (map[string]any, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}

	// 1. Check if MTProxyL binary exists
	found, err := m.telemtBinaryPresent(ctx, client)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]any{
			"protocol":          "telemt",
			"container_exists":  false,
			"container_running": false,
		}, nil
	}

	// 2. Query status JSON from CLI
	statusData, err := queryMTProxyLStatus(ctx, client)
	if err != nil {
		return nil, err
	}

	isRunning := statusData["status"] == "running"
	result := map[string]any{
		"protocol":          "telemt",
		"container_exists":  true,
		"container_running": isRunning,
	}

	if isRunning {
		result["port"] = fmt.Sprint(statusData["port"])
		domain, _ := statusData["domain"].(string)
		result["awg_params"] = map[string]any{
			"tls_emulation":   domain != "",
			"tls_domain":      domain,
			"max_connections": 0,
		}

		if secOut, _, _, _ := client.RunCommand(ctx, fmt.Sprintf("cat %s 2>/dev/null", DefaultSecretsPath)); secOut != "" {
			if entries, err := m.secretsFile.Parse(secOut); err == nil {
				result["clients_count"] = len(entries)
			}
		}
	}

	return result, nil
}

// DisableOverquotaUsers checks active clients against their quotas and disables those exceeding limits on the server.
func (m *MTProxyLManager) DisableOverquotaUsers(ctx context.Context, server *models.Server) ([]string, error) {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	out, _, code, err := client.RunCommand(ctx, fmt.Sprintf("cat %s 2>/dev/null", DefaultSecretsPath))
	if err != nil || code != 0 || strings.TrimSpace(out) == "" {
		return nil, nil
	}

	secrets, err := m.secretsFile.Parse(out)
	if err != nil {
		return nil, err
	}

	trafficOut, _, _, _ := client.RunCommand(ctx, fmt.Sprintf("%s traffic 2>/dev/null", DefaultCLIPath))
	traffic, _ := ParseTraffic(trafficOut)

	return DisableOverquotaUsers(ctx, client, DefaultCLIPath, secrets, traffic)
}
