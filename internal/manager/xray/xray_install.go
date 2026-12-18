package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/containerlog"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/google/uuid"
)

// containerXrayConfigPath is the explicit single config file passed to the
// selected pinned engine. Both pinned images default their entrypoint arguments
// (legacy -config, modern -confdir); passing -config explicitly replaces those
// defaults so the engine reads only this file and no implicit config directory
// or environment-selected config.
const containerXrayConfigPath = "/etc/xray/config.json"

var (
	// ErrXrayContainerStart reports that the replacement container could not be
	// started after the new configuration was written.
	ErrXrayContainerStart = errors.New("xray container failed to start")
	// ErrXrayReadiness reports that the replacement container failed its
	// post-apply readiness check.
	ErrXrayReadiness = errors.New("xray readiness check failed")
	// ErrXrayRollback reports that restoring the previous working configuration
	// or container failed after a launch error.
	ErrXrayRollback = errors.New("xray rollback failed")
)

// readExistingInstallState observes the config file and the mounted config
// directory before any rewrite. It reads the exact retained bytes when the file
// exists and refuses an unreadable or ambiguous state.
func readExistingInstallState(ctx context.Context, client ssh.SSHClient) (existingInstallState, error) {
	exists, err := client.FileExists(ctx, XrayConfigPath)
	if errors.Is(err, os.ErrPermission) {
		testCmd := fmt.Sprintf("test -f %s", ssh.EscapeShellArg(XrayConfigPath))
		_, errOut, code, sudoErr := client.RunSudoCommand(ctx, testCmd)
		switch {
		case sudoErr != nil:
			err = sudoErr
		case code > 1:
			err = fmt.Errorf("privileged existence check exited %d: %s", code, strings.TrimSpace(errOut))
		default:
			exists, err = code == 0, nil
		}
	}
	if err != nil {
		return existingInstallState{}, unsupportedConfigRefusal(fmt.Sprintf("the existing xray configuration could not be inspected: %v", err))
	}

	entries, listErr := listConfigDirEntries(ctx, client)
	if listErr != nil {
		return existingInstallState{}, unsupportedConfigRefusal(fmt.Sprintf("the xray config directory could not be inspected: %v", listErr))
	}
	state := existingInstallState{exists: exists, dirEntries: entries}
	if !exists {
		return state, nil
	}
	raw, readErr := readXrayConfigBytes(ctx, client)
	if readErr != nil {
		return existingInstallState{}, unsupportedConfigRefusal(fmt.Sprintf("the existing xray configuration could not be read: %v", readErr))
	}
	state.raw = raw
	return state, nil
}

// listConfigDirEntries lists every entry in the host config directory mounted
// into both the legacy and the modern engine. A listing failure is an
// unreadable state, not an empty directory.
func listConfigDirEntries(ctx context.Context, client ssh.SSHClient) ([]string, error) {
	dir := ssh.EscapeShellArg(XrayConfigDir)
	cmd := fmt.Sprintf("if [ -d %s ]; then ls -A %s; fi", dir, dir)
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("inspect xray config directory %s: %w", XrayConfigDir, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("inspect xray config directory %s exited %d: %s", XrayConfigDir, code, strings.TrimSpace(errOut))
	}
	var entries []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			entries = append(entries, name)
		}
	}
	return entries, nil
}

// readXrayConfigBytes reads the retained config exactly once so admission and
// rollback use the same bytes.
func readXrayConfigBytes(ctx context.Context, client ssh.SSHClient) ([]byte, error) {
	catCmd := fmt.Sprintf("cat %s 2>/dev/null", ssh.EscapeShellArg(XrayConfigPath))
	catOut, catErrOut, catCode, catErr := client.RunSudoCommand(ctx, catCmd)
	if catErr == nil && catCode == 0 && strings.TrimSpace(catOut) != "" && strings.TrimSpace(catOut) != "OK" {
		return []byte(catOut), nil
	}
	data, dlErr := client.DownloadFile(ctx, XrayConfigPath)
	if dlErr != nil {
		return nil, fmt.Errorf("failed to read existing xray config %s (cat code %d: %s, download err: %w)", XrayConfigPath, catCode, strings.TrimSpace(catErrOut), dlErr)
	}
	return data, nil
}

// managedIncumbentConfigDir and managedModernConfigDir are the container paths
// the panel has mounted the host config directory into. The legacy file bind
// form targets the config.json path inside them.
const (
	managedIncumbentConfigDir    = "/etc/xray"
	managedModernConfigDir       = "/usr/local/etc/xray"
	managedIncumbentConfigPath   = "/etc/xray/config.json"
	managedModernConfigFilePath  = "/usr/local/etc/xray/config.json"
	managedIncumbentConfdirArg   = "-confdir"
	managedIncumbentConfigArg    = "-config"
	managedIncumbentLaunchFormat = `{{json .Config}}{{"\n"}}{{json .Mounts}}`
	incumbentSelectorConfigFile  = "file"
	incumbentSelectorConfdir     = "dir"
)

// incumbentLaunchConfig is the subset of `docker inspect` Config fields that
// decides which configuration files an incumbent engine reads.
type incumbentLaunchConfig struct {
	Image      string   `json:"Image"`
	Entrypoint []string `json:"Entrypoint"`
	Cmd        []string `json:"Cmd"`
	Env        []string `json:"Env"`
}

// incumbentMount is one resolved container mount. The panel's managed launch
// mounts only its config directory (or the single file) read-only, plus tmpfs
// runtime paths; Docker adds the runtime hosts/resolver files.
type incumbentMount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

// incumbentLaunch is the effective launch descriptor of the retained container.
type incumbentLaunch struct {
	Config incumbentLaunchConfig
	Mounts []incumbentMount
}

// inspectIncumbentLaunch reads the retained container's effective launch
// descriptor without touching the host. present=false means no container under
// the panel name exists; an unreadable descriptor is a refusal, not absence.
func inspectIncumbentLaunch(ctx context.Context, client ssh.SSHClient) (incumbentLaunch, bool, error) {
	cmd := fmt.Sprintf("docker inspect -f %s %s",
		ssh.EscapeShellArg(managedIncumbentLaunchFormat),
		ssh.EscapeShellArg(XrayContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil {
		return incumbentLaunch{}, false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch inputs could not be inspected: %v", err))
	}
	if code != 0 {
		combined := strings.ToLower(strings.TrimSpace(out + " " + errOut))
		if code == 1 && (strings.Contains(combined, "no such") || strings.Contains(combined, "not found")) {
			return incumbentLaunch{}, false, nil
		}
		return incumbentLaunch{}, false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch inputs could not be inspected (code %d): %s", code, strings.TrimSpace(errOut)))
	}
	launch, parseErr := parseIncumbentLaunchOutput(out)
	if parseErr != nil {
		return incumbentLaunch{}, false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch inputs could not be read: %v", parseErr))
	}
	return launch, true, nil
}

// parseIncumbentLaunchOutput decodes the two-line Config/Mounts JSON produced
// by the inspect template.
func parseIncumbentLaunchOutput(out string) (incumbentLaunch, error) {
	lines := strings.SplitN(strings.TrimRight(out, "\n"), "\n", 2)
	if len(lines) != 2 {
		return incumbentLaunch{}, errors.New("unexpected inspect output")
	}
	var launch incumbentLaunch
	if err := json.Unmarshal([]byte(lines[0]), &launch.Config); err != nil {
		return incumbentLaunch{}, err
	}
	if err := json.Unmarshal([]byte(lines[1]), &launch.Mounts); err != nil {
		return incumbentLaunch{}, fmt.Errorf("mounts: %w", err)
	}
	return launch, nil
}

// provenIncumbentEntrypoints are the pinned engine entrypoints used by the
// legacy and modern managed launches; anything else is an unknown engine.
var provenIncumbentEntrypoints = map[string]struct{}{
	"/usr/bin/xray":       {},
	"/usr/local/bin/xray": {},
}

// managedIncumbentArgSelectors maps the exact recognized config-selection
// arguments to what they require: the single config file or the managed
// confdir. Anything else is an unsupported launch input.
var managedIncumbentArgSelectors = map[string]string{
	managedIncumbentConfigArg + " " + managedIncumbentConfigPath:    incumbentSelectorConfigFile,
	managedIncumbentConfigArg + "=" + managedIncumbentConfigPath:    incumbentSelectorConfigFile,
	managedIncumbentConfdirArg + " " + managedModernConfigDir:       incumbentSelectorConfdir,
	managedIncumbentConfdirArg + " " + managedModernConfigDir + "/": incumbentSelectorConfdir,
	managedIncumbentConfdirArg + "=" + managedModernConfigDir:       incumbentSelectorConfdir,
	managedIncumbentConfdirArg + "=" + managedModernConfigDir + "/": incumbentSelectorConfdir,
}

// proveIncumbentLaunchInputs refuses a retained container whose effective
// launch inputs are not limited to the known managed config file. Both pinned
// images accept more than one config source, so the canonical file on disk
// proves nothing about what the incumbent reads; verify the container's own
// launch descriptor before any proof or upload.
func proveIncumbentLaunchInputs(ctx context.Context, client ssh.SSHClient) error {
	launch, present, err := inspectIncumbentLaunch(ctx, client)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	return validateIncumbentLaunchInputs(launch)
}

// validateIncumbentLaunchInputs accepts only the recognized legacy/current
// managed launch forms: the pinned xray binary, no config-selecting environment,
// read-only mounts of the managed config path, and either the single explicit
// config file or the modern confdir pointing at the managed directory.
func validateIncumbentLaunchInputs(launch incumbentLaunch) error {
	if err := validateIncumbentEngineImage(launch.Config.Image); err != nil {
		return err
	}
	if err := validateIncumbentLaunchProcess(launch); err != nil {
		return err
	}
	dirMounts, fileMounts, err := classifyIncumbentMounts(launch.Mounts)
	if err != nil {
		return err
	}
	return validateIncumbentConfigArgs(launch.Config.Cmd, dirMounts, fileMounts)
}

// validateIncumbentLaunchProcess checks the engine binary and environment.
func validateIncumbentLaunchProcess(launch incumbentLaunch) error {
	entrypoint := launch.Config.Entrypoint
	if len(entrypoint) != 1 {
		return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch uses unsupported entrypoint %q; the managed launch starts the pinned xray binary", entrypoint))
	}
	if _, ok := provenIncumbentEntrypoints[entrypoint[0]]; !ok {
		return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch uses unsupported entrypoint %q; the managed launch starts the pinned xray binary", entrypoint[0]))
	}
	for _, entry := range launch.Config.Env {
		name, _, _ := strings.Cut(entry, "=")
		if selectsIncumbentConfigEnv(name) {
			return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch sets unsupported environment input %q; the managed launch selects only %s", name, XrayConfigPath))
		}
	}
	return nil
}

// selectsIncumbentConfigEnv reports whether an environment variable could
// select a configuration file or directory for the engine.
func selectsIncumbentConfigEnv(name string) bool {
	upper := strings.ToUpper(name)
	return strings.HasPrefix(upper, "XRAY_") ||
		strings.Contains(upper, "CONFDIR") ||
		strings.Contains(upper, "CONFIG") ||
		strings.Contains(upper, "LOCATION")
}

// classifyIncumbentMounts validates every container mount and records which
// managed config destinations are present.
func classifyIncumbentMounts(mounts []incumbentMount) (map[string]bool, map[string]bool, error) {
	dirMounts := make(map[string]bool)
	fileMounts := make(map[string]bool)
	for _, mount := range mounts {
		switch mount.Type {
		case "tmpfs":
			if !isManagedTmpfsPath(mount.Destination) {
				return nil, nil, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch mounts unsupported tmpfs at %q", mount.Destination))
			}
		case "bind":
			if err := applyIncumbentBindMount(mount, dirMounts, fileMounts); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch uses unsupported %s mount at %q", mount.Type, mount.Destination))
		}
	}
	return dirMounts, fileMounts, nil
}

// isManagedTmpfsPath reports whether a tmpfs mount is one of the panel's two
// runtime temp paths.
func isManagedTmpfsPath(destination string) bool {
	return destination == "/tmp" || destination == "/run"
}

// applyIncumbentBindMount validates one bind mount and records accepted managed
// config destinations.
func applyIncumbentBindMount(mount incumbentMount, dirMounts, fileMounts map[string]bool) error {
	kind, accepted, err := classifyIncumbentBindMount(mount)
	if err != nil {
		return err
	}
	if !accepted {
		return nil
	}
	if kind == incumbentSelectorConfigFile {
		fileMounts[mount.Destination] = true
	} else {
		dirMounts[mount.Destination] = true
	}
	return nil
}

// classifyIncumbentBindMount recognizes only mounts sourced from the managed
// config directory or file at the engine's known container paths.
func classifyIncumbentBindMount(mount incumbentMount) (string, bool, error) {
	switch mount.Destination {
	case managedIncumbentConfigDir, managedModernConfigDir:
		if mount.Source != XrayConfigDir || mount.RW {
			return "", false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch mounts %q at %q instead of the read-only managed config directory %s", mount.Source, mount.Destination, XrayConfigDir))
		}
		return incumbentSelectorConfdir, true, nil
	case managedIncumbentConfigPath, managedModernConfigFilePath:
		if mount.Source != XrayConfigPath || mount.RW {
			return "", false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch mounts %q at %q instead of the read-only managed config file %s", mount.Source, mount.Destination, XrayConfigPath))
		}
		return incumbentSelectorConfigFile, true, nil
	case "/etc/resolv.conf", "/etc/hostname", "/etc/hosts":
		// Docker runtime files; not engine configuration inputs.
		return "", false, nil
	default:
		return "", false, unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch mounts unsupported input %q from %q", mount.Destination, mount.Source))
	}
}

// validateIncumbentConfigArgs accepts only the recognized managed launch
// arguments and requires the managed config source they select to be mounted.
func validateIncumbentConfigArgs(args []string, dirMounts, fileMounts map[string]bool) error {
	selector, ok := managedIncumbentArgSelectors[strings.Join(args, " ")]
	if !ok {
		return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch uses unsupported config arguments %q; the managed launch reads only %s", args, XrayConfigPath))
	}
	switch selector {
	case incumbentSelectorConfigFile:
		if !dirMounts[managedIncumbentConfigDir] && !fileMounts[managedIncumbentConfigPath] {
			return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch does not mount %s from the managed config %s", managedIncumbentConfigPath, XrayConfigPath))
		}
	case incumbentSelectorConfdir:
		if !dirMounts[managedModernConfigDir] {
			return unsupportedConfigRefusal(fmt.Sprintf("the existing xray container launch selects confdir %s without mounting the managed config directory %s read-only there", managedModernConfigDir, XrayConfigDir))
		}
	}
	return nil
}

type containerLaunchOptions struct {
	image            string
	engineProfile    string
	existingCfgBytes []byte
	server           *models.Server
	portPrimary      int
	serverName       string
	pubB64           string
	shortID          string
	flow             string
	clients          []XrayClient
	skipProbe        bool
	// disableContainerLog is the operator's explicit opt-out from keeping the
	// container's own log. Left false, the log stays readable so a readiness
	// failure can report what the engine did.
	disableContainerLog bool
}

func (m *XrayManager) pullImage(ctx context.Context, client ssh.SSHClient, image string) error {
	pullCmd := fmt.Sprintf("docker pull %s", ssh.EscapeShellArg(image))
	if _, pullErrOut, pullCode, pullErr := client.RunSudoCommand(ctx, pullCmd); pullErr != nil || pullCode != 0 {
		return fmt.Errorf("failed to pull xray image %s (code %d): %s: %w", image, pullCode, strings.TrimSpace(pullErrOut), pullErr)
	}
	return nil
}

func (m *XrayManager) inspectContainer(ctx context.Context, client ssh.SSHClient, containerName string) (bool, bool, error) {
	inspectCmd := fmt.Sprintf("docker inspect -f '{{.State.Running}}' %s", ssh.EscapeShellArg(containerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, inspectCmd)
	if err != nil {
		return false, false, fmt.Errorf("failed to inspect container %s: %w", containerName, err)
	}
	if code == 0 {
		fields := strings.Fields(strings.TrimSpace(out))
		running := len(fields) > 0 && fields[0] == "true"
		return true, running, nil
	}

	combinedErr := strings.ToLower(strings.TrimSpace(errOut + " " + out))
	if code == 1 && (strings.Contains(combinedErr, "no such") || strings.Contains(combinedErr, "not found")) {
		return false, false, nil
	}

	return false, false, fmt.Errorf("failed to inspect container %s (code %d): %s", containerName, code, strings.TrimSpace(errOut))
}

func (m *XrayManager) recoverStopFailure(
	ctx context.Context,
	client ssh.SSHClient,
	existingCfgBytes []byte,
	stopCode int,
	stopErrOut string,
	stopErr error,
) error {
	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer recCancel()
	var recErrs []string
	if len(existingCfgBytes) > 0 {
		if rUpErr := client.UploadSudoFile(recCtx, XrayConfigPath, existingCfgBytes, 0600); rUpErr != nil {
			recErrs = append(recErrs, fmt.Sprintf("failed to restore config: %v", rUpErr))
		}
	}
	startCmd := fmt.Sprintf("docker start %s", ssh.EscapeShellArg(XrayContainerName))
	if _, sErrOut, sCode, sErr := client.RunSudoCommand(recCtx, startCmd); sErr != nil || sCode != 0 {
		recErrs = append(recErrs, fmt.Sprintf("failed to restart container (code %d): %s: %v", sCode, strings.TrimSpace(sErrOut), sErr))
	}
	errBase := fmt.Errorf("failed to stop existing xray container for staging (code %d): %s: %w", stopCode, strings.TrimSpace(stopErrOut), stopErr)
	if len(recErrs) > 0 {
		return fmt.Errorf("%w (recovery failures: %s)", errBase, strings.Join(recErrs, "; "))
	}
	return errBase
}

func (m *XrayManager) recoverRenameFailure(
	ctx context.Context,
	client ssh.SSHClient,
	backupContainerName string,
	existingCfgBytes []byte,
	wasRunning bool,
	renameCode int,
	renameErrOut string,
	renameErr error,
) error {
	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer recCancel()
	var recErrs []string
	if len(existingCfgBytes) > 0 {
		if rUpErr := client.UploadSudoFile(recCtx, XrayConfigPath, existingCfgBytes, 0600); rUpErr != nil {
			recErrs = append(recErrs, fmt.Sprintf("failed to restore config: %v", rUpErr))
		}
	}

	origExists, _, oErr := m.inspectContainer(recCtx, client, XrayContainerName)
	backupExists, _, bErr := m.inspectContainer(recCtx, client, backupContainerName)
	if oErr != nil || bErr != nil {
		recErrs = append(recErrs, fmt.Sprintf("failed to inspect container state during rename rollback (orig err: %v, backup err: %v)", oErr, bErr))
	} else if backupExists && !origExists {
		undoRenameCmd := fmt.Sprintf("docker rename %s %s",
			ssh.EscapeShellArg(backupContainerName),
			ssh.EscapeShellArg(XrayContainerName),
		)
		if _, uOut, uCode, uErr := client.RunSudoCommand(recCtx, undoRenameCmd); uErr != nil || uCode != 0 {
			recErrs = append(recErrs, fmt.Sprintf("failed to revert container rename (code %d): %s: %v", uCode, strings.TrimSpace(uOut), uErr))
		}
	}

	if wasRunning {
		startCmd := fmt.Sprintf("docker start %s", ssh.EscapeShellArg(XrayContainerName))
		if _, sErrOut, sCode, sErr := client.RunSudoCommand(recCtx, startCmd); sErr != nil || sCode != 0 {
			recErrs = append(recErrs, fmt.Sprintf("failed to restart container (code %d): %s: %v", sCode, strings.TrimSpace(sErrOut), sErr))
		}
	}
	errBase := fmt.Errorf("failed to stage existing xray container for replacement (code %d): %s: %w", renameCode, strings.TrimSpace(renameErrOut), renameErr)
	if len(recErrs) > 0 {
		return fmt.Errorf("%w (recovery failures: %s)", errBase, strings.Join(recErrs, "; "))
	}
	return errBase
}

func (m *XrayManager) stageExistingContainer(
	ctx context.Context,
	client ssh.SSHClient,
	backupContainerName string,
	existingCfgBytes []byte,
) (bool, bool, error) {
	hasExistingContainer, wasRunning, err := m.inspectContainer(ctx, client, XrayContainerName)
	if err != nil {
		if len(existingCfgBytes) > 0 {
			recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer recCancel()
			if rUpErr := client.UploadSudoFile(recCtx, XrayConfigPath, existingCfgBytes, 0600); rUpErr != nil {
				return false, false, fmt.Errorf("%w (recovery failures: failed to restore config: %v)", err, rUpErr)
			}
		}
		return false, false, err
	}
	if hasExistingContainer {
		if len(existingCfgBytes) == 0 {
			return false, false, fmt.Errorf("existing xray container detected but original configuration could not be recovered; aborting to preserve container state")
		}
		rmBackupCmd := fmt.Sprintf("docker rm -fv %s 2>/dev/null || true", ssh.EscapeShellArg(backupContainerName))
		_, _, _, _ = client.RunSudoCommand(ctx, rmBackupCmd)

		if wasRunning {
			stopCmd := fmt.Sprintf("docker stop %s", ssh.EscapeShellArg(XrayContainerName))
			if _, stopErrOut, stopCode, stopErr := client.RunSudoCommand(ctx, stopCmd); stopErr != nil || stopCode != 0 {
				recErr := m.recoverStopFailure(ctx, client, existingCfgBytes, stopCode, stopErrOut, stopErr)
				return false, false, recErr
			}
		}

		renameCmd := fmt.Sprintf("docker rename %s %s",
			ssh.EscapeShellArg(XrayContainerName),
			ssh.EscapeShellArg(backupContainerName),
		)
		if _, renameErrOut, renameCode, renameErr := client.RunSudoCommand(ctx, renameCmd); renameErr != nil || renameCode != 0 {
			recErr := m.recoverRenameFailure(ctx, client, backupContainerName, existingCfgBytes, wasRunning, renameCode, renameErrOut, renameErr)
			return false, false, recErr
		}
	} else {
		rmCmd := fmt.Sprintf("docker rm -fv %s 2>/dev/null || true", ssh.EscapeShellArg(XrayContainerName))
		_, _, _, _ = client.RunSudoCommand(ctx, rmCmd)
		hasExistingContainer = false
		wasRunning = false
	}
	return hasExistingContainer, wasRunning, nil
}

func (m *XrayManager) verifyContainerReadiness(ctx context.Context, client ssh.SSHClient, opts containerLaunchOptions) error {
	const (
		readinessAttempts = 3
		readinessInterval = 50 * time.Millisecond
		// How long a refused connection is retried while xray finishes binding
		// its port, and how often. Bounded on purpose: a listener that never
		// comes up still fails the install.
		probeStartupBudget = 10 * time.Second
		probeRetryInterval = 250 * time.Millisecond
	)

	for attempt := 1; attempt <= readinessAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(readinessInterval):
			}
		}

		checkCmd := fmt.Sprintf("docker inspect -f '{{.State.Running}} {{.State.Restarting}}' %s", ssh.EscapeShellArg(XrayContainerName))
		out, errOut, code, err := client.RunSudoCommand(ctx, checkCmd)
		if err != nil || code != 0 {
			logCmd := fmt.Sprintf("docker logs --tail 50 %s 2>&1", ssh.EscapeShellArg(XrayContainerName))
			logsOut, _, _, _ := client.RunSudoCommand(ctx, logCmd)
			return fmt.Errorf("xray container failed to inspect on readiness check (attempt %d, code %d): %s: %w (logs: %s)",
				attempt, code, strings.TrimSpace(errOut), err, strings.TrimSpace(logsOut))
		}
		fields := strings.Fields(strings.TrimSpace(out))
		if len(fields) < 2 || fields[0] != "true" || fields[1] != "false" {
			logCmd := fmt.Sprintf("docker logs --tail 50 %s 2>&1", ssh.EscapeShellArg(XrayContainerName))
			logsOut, _, _, _ := client.RunSudoCommand(ctx, logCmd)
			return fmt.Errorf("xray container readiness check failed (attempt %d, state: %s, logs: %s)",
				attempt, strings.TrimSpace(out), strings.TrimSpace(logsOut))
		}
	}

	m.mu.Lock()
	probeFn := m.vlessProbeFn
	trafficProbeFn := m.vlessTrafficProbeFn
	m.mu.Unlock()

	hasClients := len(opts.clients) > 0
	var activeProbeFn VLESSProbeFunc
	probeMode := "REALITY handshake"

	if hasClients {
		if trafficProbeFn != nil {
			activeProbeFn = trafficProbeFn
			probeMode = "VLESS traffic"
		} else if probeFn != nil {
			// Fallback to handshake probe if traffic probe is not explicitly configured
			activeProbeFn = probeFn
			probeMode = "REALITY handshake"
		}
	} else {
		// Fresh install without clients: keep TLS handshake probe and document it explicitly.
		// Fresh installs have an empty clients list, so VLESS client traffic authorization
		// cannot be tested until user credentials are added. The REALITY TLS probe verifies
		// container startup, TLS certificate/key configuration, and shortID handling.
		activeProbeFn = probeFn
		probeMode = "REALITY handshake"
	}

	if !opts.skipProbe && activeProbeFn != nil && opts.server != nil && opts.portPrimary > 0 {
		probeUUID := ""
		probeFlow := opts.flow
		if hasClients {
			probeUUID = opts.clients[0].ID
			probeFlow = opts.clients[0].Flow
		}
		if probeUUID == "" {
			probeUUID = uuid.NewString()
		}

		probeParams := models.VLESSRealityParams{
			UUID:          probeUUID,
			Flow:          probeFlow,
			PublicKey:     opts.pubB64,
			ShortID:       opts.shortID,
			ServerName:    opts.serverName,
			EngineProfile: opts.engineProfile,
		}
		endpoint := net.JoinHostPort(strings.Trim(strings.TrimSpace(opts.server.Host), "[]"), strconv.Itoa(opts.portPrimary))
		const probeTimeout = 5 * time.Second

		// A container reports "running" before xray has bound its port, so a
		// refused connection is a startup race rather than a defect: retry it
		// inside a bounded window instead of failing the install. Every other
		// error is returned immediately -- retrying a configuration defect only
		// delays the failure and blurs the cause.
		probeErr := probeWithStartupRetry(
			ctx, activeProbeFn, endpoint, probeParams,
			probeTimeout, probeStartupBudget, probeRetryInterval,
		)

		if probeErr != nil {
			if probeMode == "VLESS traffic" && isExternalDestinationError(probeErr) {
				// Third-party TLS alert, protocol, or destination reachability error:
				// verify container directly via REALITY handshake to avoid false rollback.
				if probeFn != nil {
					hCtx, hCancel := context.WithTimeout(ctx, probeTimeout)
					defer hCancel()
					if _, hErr := probeFn(hCtx, endpoint, probeParams, probeTimeout); hErr != nil {
						logCmd := fmt.Sprintf("docker logs --tail 50 %s 2>&1", ssh.EscapeShellArg(XrayContainerName))
						logsOut, _, _, _ := client.RunSudoCommand(ctx, logCmd)
						return fmt.Errorf("xray container failed REALITY handshake fallback: %w (logs: %s)", hErr, strings.TrimSpace(logsOut))
					}
				}
				return nil
			}
			logCmd := fmt.Sprintf("docker logs --tail 50 %s 2>&1", ssh.EscapeShellArg(XrayContainerName))
			logsOut, _, _, _ := client.RunSudoCommand(ctx, logCmd)
			return fmt.Errorf("xray container failed %s readiness probe: %w (logs: %s)", probeMode, probeErr, strings.TrimSpace(logsOut))
		}
	}

	return nil
}

// probeWithStartupRetry runs the readiness probe until it succeeds, fails for a
// reason other than a listener that has not bound yet, or the startup window
// expires. Each attempt gets a fresh probe budget: reusing an expired context
// would make every retry fail instantly.
func probeWithStartupRetry(
	ctx context.Context,
	probe VLESSProbeFunc,
	endpoint string,
	params models.VLESSRealityParams,
	timeout time.Duration,
	budget time.Duration,
	interval time.Duration,
) error {
	deadline := time.Now().Add(budget)
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		_, err := probe(attemptCtx, endpoint, params, timeout)
		cancel()

		if err == nil || !isListenerNotReady(err) || !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// isListenerNotReady reports whether the probe failed because the server has not
// bound its port yet. The container reports "running" before xray opens its
// listener, so this exact failure is a startup race, not a defect.
//
// It must match only the endpoint dial ("vless: dial: dial tcp <endpoint>"), not
// a refused destination dialed *through* the tunnel: retrying the latter would
// hide a real destination problem behind a startup delay.
func isListenerNotReady(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "vless: dial: dial tcp") &&
		strings.Contains(msg, "connection refused")
}

func isExternalDestinationError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "reality verification failed") ||
		strings.Contains(msg, "vless: dial:") ||
		strings.Contains(msg, "build handshake state") ||
		strings.Contains(msg, "derive auth key") ||
		strings.Contains(msg, "unauthorized client") ||
		strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "deadline exceeded") ||
		strings.Contains(msg, "i/o timeout") {
		return false
	}
	return strings.Contains(msg, "remote error: tls:") ||
		strings.Contains(msg, "tls: handshake failure") ||
		strings.Contains(msg, "tls: failed to verify certificate") ||
		strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "invalid http response")
}

func (m *XrayManager) launchContainer(ctx context.Context, client ssh.SSHClient, opts containerLaunchOptions) error {
	backupContainerName := fmt.Sprintf("%s-backup", XrayContainerName)

	hasExistingContainer, wasRunning, err := m.stageExistingContainer(ctx, client, backupContainerName, opts.existingCfgBytes)
	if err != nil {
		return err
	}

	rollback := func(triggerErr error) error {
		recoveryCtx, recoveryCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer recoveryCancel()

		rmFailedCmd := fmt.Sprintf("docker stop %s 2>/dev/null || true; docker rm -fv %s 2>/dev/null || true",
			ssh.EscapeShellArg(XrayContainerName), ssh.EscapeShellArg(XrayContainerName))
		_, _, _, _ = client.RunSudoCommand(recoveryCtx, rmFailedCmd)

		if hasExistingContainer {
			if len(opts.existingCfgBytes) > 0 {
				if rUpErr := client.UploadSudoFile(recoveryCtx, XrayConfigPath, opts.existingCfgBytes, 0600); rUpErr != nil {
					return fmt.Errorf("%w: %w (rollback failed to restore previous config: %v)", ErrXrayRollback, triggerErr, rUpErr)
				}
			}
			restoreCmd := fmt.Sprintf("docker rename %s %s",
				ssh.EscapeShellArg(backupContainerName), ssh.EscapeShellArg(XrayContainerName))
			if wasRunning {
				restoreCmd += fmt.Sprintf(" && docker start %s", ssh.EscapeShellArg(XrayContainerName))
			}
			if _, rErrOut, rCode, rErr := client.RunSudoCommand(recoveryCtx, restoreCmd); rErr != nil || rCode != 0 {
				return fmt.Errorf("%w: %w (rollback failed to restore previous container, code %d: %s: %v)",
					ErrXrayRollback, triggerErr, rCode, strings.TrimSpace(rErrOut), rErr)
			}
			// docker rename fails while the failed container still holds the
			// panel name, so a successful rename also establishes its removal.
			return fmt.Errorf("%w (rolled back to previous container)", triggerErr)
		}
		if len(opts.existingCfgBytes) > 0 {
			if rUpErr := client.UploadSudoFile(recoveryCtx, XrayConfigPath, opts.existingCfgBytes, 0600); rUpErr != nil {
				return fmt.Errorf("%w: %w (rollback failed to restore previous config: %v)", ErrXrayRollback, triggerErr, rUpErr)
			}
			return fmt.Errorf("%w: %w", ErrXrayConfigRestoredCleanupUnconfirmed, triggerErr)
		}
		return fmt.Errorf("%w: %w", ErrXrayFreshInstallLeftover, triggerErr)
	}

	runCmd := fmt.Sprintf(`docker run -d \
--name %s \
--restart unless-stopped \
--network host \
--user 0:0 \
--cap-drop ALL \
--cap-add NET_BIND_SERVICE \
--security-opt no-new-privileges:true \
%s \
--tmpfs /tmp:rw,noexec,nosuid,size=16m \
--tmpfs /run:rw,noexec,nosuid,size=16m \
-v %s:/etc/xray:ro \
-v %s:/usr/local/etc/xray:ro \
%s -config %s`,
		ssh.EscapeShellArg(XrayContainerName),
		containerlog.RunArgs(opts.disableContainerLog),
		ssh.EscapeShellArg(XrayConfigDir),
		ssh.EscapeShellArg(XrayConfigDir),
		ssh.EscapeShellArg(opts.image),
		ssh.EscapeShellArg(containerXrayConfigPath),
	)

	if _, errOut, code, err := client.RunSudoCommand(ctx, runCmd); err != nil || code != 0 {
		return rollback(fmt.Errorf("%w: failed to run xray container (code %d): %s: %w", ErrXrayContainerStart, code, strings.TrimSpace(errOut), err))
	}

	if err := m.verifyContainerReadiness(ctx, client, opts); err != nil {
		return rollback(fmt.Errorf("%w: %w", ErrXrayReadiness, err))
	}

	if hasExistingContainer {
		rmBackupCmd := fmt.Sprintf("docker rm -fv %s 2>/dev/null || true", ssh.EscapeShellArg(backupContainerName))
		_, _, _, _ = client.RunSudoCommand(ctx, rmBackupCmd)
	}

	return nil
}

func determineRunningEngineVersion(ctx context.Context, client ssh.SSHClient) string {
	verCmd := fmt.Sprintf("docker exec %s xray version 2>/dev/null", ssh.EscapeShellArg(XrayContainerName))
	if verOut, _, code, err := client.RunSudoCommand(ctx, verCmd); err == nil && code == 0 && strings.TrimSpace(verOut) != "" {
		if fields := strings.Fields(strings.TrimSpace(verOut)); len(fields) >= 2 && strings.EqualFold(fields[0], "Xray") {
			return fields[1]
		}
	}
	return ""
}

// ensureConfigRecoverableBeforeUpload aborts before writing XrayConfigPath when
// an existing container is present but its original configuration could not be
// recovered, so credentials and container state are preserved.
func (m *XrayManager) ensureConfigRecoverableBeforeUpload(ctx context.Context, client ssh.SSHClient, existingCfgBytes []byte) error {
	if len(existingCfgBytes) != 0 {
		return nil
	}
	hasExistingContainer, _, inspectErr := m.inspectContainer(ctx, client, XrayContainerName)
	if inspectErr != nil {
		return fmt.Errorf("failed to check existing xray container before config upload: %w", inspectErr)
	}
	if hasExistingContainer {
		return fmt.Errorf("existing xray container detected but original configuration could not be recovered; aborting to preserve container state")
	}
	return nil
}

// admitInstallTarget performs the under-lock admission and target proof for one
// install request before any rewrite: it observes the retained state, admits a
// fresh install or the complete managed template, derives the upload bytes and
// probe tuple from the same managed inputs, and proves the selected target from
// the deployment-equivalent environment. Any failure leaves the host untouched
// and lets the operator re-select.
func (m *XrayManager) admitInstallTarget(
	ctx context.Context,
	client ssh.SSHClient,
	server *models.Server,
	params map[string]any,
	req installRequest,
) (installPlan, error) {
	state, err := readExistingInstallState(ctx, client)
	if err != nil {
		return installPlan{}, err
	}
	if err := proveIncumbentLaunchInputs(ctx, client); err != nil {
		return installPlan{}, err
	}
	if !state.exists {
		// Safety check before mutating configuration on disk: if an existing
		// container is detected but its original configuration could not be
		// recovered, abort before writing XrayConfigPath.
		if err := m.ensureConfigRecoverableBeforeUpload(ctx, client, nil); err != nil {
			return installPlan{}, err
		}
	}
	plan, err := buildInstallPlan(state, req, server)
	if err != nil {
		return installPlan{}, err
	}
	if err := m.revalidateTarget(ctx, client, server.Host, plan.scope, extractVLESSTargetEvidence(params["vless_options"])); err != nil {
		return installPlan{}, err
	}
	return plan, nil
}

// Install prepares the host, renders VLESS+REALITY configuration, and launches amnezia-xray.
func (m *XrayManager) Install(ctx context.Context, server *models.Server, params map[string]any) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	unlock, err := m.lockServer(ctx, client, server)
	if err != nil {
		return err
	}
	defer unlock()

	// 1. Check Docker is installed
	if b, ok := params["docker_bootstrapped"].(bool); !ok || !b {
		out, _, code, _ := client.RunCommand(ctx, "docker --version")
		if code != 0 || !strings.Contains(strings.ToLower(out), "docker") {
			return errors.New("docker is not installed on the remote server")
		}
	}

	// 2. Parse installation options and resolve engine profile
	portPrimary, serverName, flow, hasPort, hasServerName, hasFlow, profile, err := parseXrayInstallOptions(ctx, client, params, server)
	if err != nil {
		return err
	}

	// 3. Admit the retained state under the existing lock before any rewrite
	// and prove the selected target from the deployment-equivalent environment.
	// Only a fresh install or the complete known managed template is accepted;
	// the upload bytes and the probe tuple come from the same managed inputs.
	plan, err := m.admitInstallTarget(ctx, client, server, params, installRequest{
		port:          portPrimary,
		hasPort:       hasPort,
		serverName:    serverName,
		hasServerName: hasServerName,
		flow:          flow,
		hasFlow:       hasFlow,
		engineProfile: string(profile.Name),
	})
	if err != nil {
		return err
	}

	// 5. Create directory structure
	mkdirCmd := fmt.Sprintf("mkdir -p %s && chmod 0700 %s", ssh.EscapeShellArg(XrayConfigDir), ssh.EscapeShellArg(XrayConfigDir))
	if _, errOut, code, err := client.RunSudoCommand(ctx, mkdirCmd); err != nil || code != 0 {
		return fmt.Errorf("failed to create xray config directory (code %d): %s: %w", code, errOut, err)
	}

	// 6. Pre-pull / validate container image BEFORE mutating live configuration on disk.
	if err := m.pullImage(ctx, client, profile.Image); err != nil {
		return err
	}

	// 7. Upload the exact admitted config.json
	if err := client.UploadSudoFile(ctx, XrayConfigPath, plan.cfgBytes, 0600); err != nil {
		if len(plan.existingBytes) > 0 {
			recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer recCancel()
			if rUpErr := client.UploadSudoFile(recCtx, XrayConfigPath, plan.existingBytes, 0600); rUpErr != nil {
				return fmt.Errorf("upload xray config: %w (recovery failures: failed to restore config: %v)", err, rUpErr)
			}
		}
		return fmt.Errorf("upload xray config: %w", err)
	}

	// 7. Launch amnezia-xray container with resolved profile image and verify readiness before deleting backup
	skipProbe, _ := params["skip_probe"].(bool)
	disableContainerLog, _ := params[containerlog.DisableParam].(bool)
	launchOpts := containerLaunchOptions{
		image:               profile.Image,
		engineProfile:       string(profile.Name),
		existingCfgBytes:    plan.existingBytes,
		server:              server,
		portPrimary:         plan.portPrimary,
		serverName:          plan.serverName,
		pubB64:              plan.pubB64,
		shortID:             plan.shortID,
		flow:                plan.flow,
		clients:             plan.clients,
		skipProbe:           skipProbe,
		disableContainerLog: disableContainerLog,
	}
	if err := m.launchContainer(ctx, client, launchOpts); err != nil {
		return err
	}

	// Determine running engine version from container inspect/exec
	runningVersion := determineRunningEngineVersion(ctx, client)

	// Update server.Protocols in-memory for caller awareness
	if server.Protocols == nil {
		server.Protocols = make(map[string]any)
	}
	protoMeta, _ := server.Protocols[models.ProtocolVLESS].(map[string]any)
	if protoMeta == nil {
		protoMeta = make(map[string]any)
	}
	protoMeta["installed"] = true
	protoMeta["port"] = plan.portPrimary
	protoMeta["server_name"] = plan.serverName
	protoMeta["public_key"] = plan.pubB64
	protoMeta["short_id"] = plan.shortID
	protoMeta["flow"] = plan.flow
	protoMeta["engine_profile"] = string(profile.Name)
	protoMeta["engine_version"] = profile.Version
	protoMeta["engine_image"] = profile.Image
	if runningVersion != "" {
		protoMeta["running_engine_version"] = runningVersion
	} else {
		delete(protoMeta, "running_engine_version")
		if pMap, ok := protoMeta["params"].(map[string]any); ok && pMap != nil {
			delete(pMap, "running_engine_version")
		}
	}
	server.Protocols[models.ProtocolVLESS] = protoMeta

	return nil
}

// Uninstall terminates and removes the amnezia-xray container and config directory.
func (m *XrayManager) Uninstall(ctx context.Context, server *models.Server) error {
	client, err := m.getSSHClient(ctx, server)
	if err != nil {
		return err
	}

	unlock, err := m.lockServer(ctx, client, server)
	if err != nil {
		return err
	}
	defer unlock()

	// 1. Inspect whether container is absent
	inspectCmd := fmt.Sprintf("docker inspect %s", ssh.EscapeShellArg(XrayContainerName))
	out, errOut, code, err := client.RunSudoCommand(ctx, inspectCmd)
	if err != nil {
		return fmt.Errorf("failed to inspect xray container: %w", err)
	}

	containerAbsent := false
	if code != 0 {
		combined := strings.ToLower(out + " " + errOut)
		if strings.Contains(combined, "no such") {
			containerAbsent = true
		} else {
			return fmt.Errorf("failed to inspect xray container (code %d): %s", code, strings.TrimSpace(errOut))
		}
	} else if strings.TrimSpace(out) == "false false" {
		containerAbsent = true
	}

	// 2. If present, stop and remove container without || true
	if !containerAbsent {
		rmCmd := fmt.Sprintf("docker stop %s && docker rm -fv %s",
			ssh.EscapeShellArg(XrayContainerName),
			ssh.EscapeShellArg(XrayContainerName),
		)
		if _, errOut, code, err := client.RunSudoCommand(ctx, rmCmd); err != nil || code != 0 {
			return fmt.Errorf("failed to stop and remove xray container (code %d): %s: %w", code, strings.TrimSpace(errOut), err)
		}

		verifyOut, verifyErrOut, verifyCode, verifyErr := client.RunSudoCommand(ctx, inspectCmd)
		if verifyErr != nil {
			return fmt.Errorf("failed to verify xray container removal: %w", verifyErr)
		}
		if verifyCode == 0 && strings.TrimSpace(verifyOut) != "false false" {
			return fmt.Errorf("xray container %s still present after removal", XrayContainerName)
		}
		if verifyCode != 0 && !strings.Contains(strings.ToLower(verifyOut+" "+verifyErrOut), "no such") {
			return fmt.Errorf("unexpected inspect status for %s (code %d): %s", XrayContainerName, verifyCode, strings.TrimSpace(verifyErrOut))
		}
	}

	// 3. Remove configuration directory only after container removal is confirmed
	rmDirCmd := fmt.Sprintf("rm -rf %s", ssh.EscapeShellArg(XrayConfigDir))
	if _, errOut, code, err := client.RunSudoCommand(ctx, rmDirCmd); err != nil || code != 0 {
		return fmt.Errorf("failed to remove xray config directory (code %d): %s: %w", code, strings.TrimSpace(errOut), err)
	}

	if server.Protocols != nil {
		delete(server.Protocols, models.ProtocolVLESS)
	}
	return nil
}
