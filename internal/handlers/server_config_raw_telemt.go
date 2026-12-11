package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// precheckTelemt checks the candidate that restart will read as well as the
// current target. A settings save must not switch to an external or manual engine.
func (s *rawConfigSave) precheckTelemt() error {
	candidate, err := parseMTProxyLSettings(s.text)
	if errors.Is(err, errMTProxyLUnmanagedCandidate) {
		return &rawConfigStepError{rawConfigStepRefuse, "The text selects an external or manually configured MTProxyL engine, so the panel cannot apply it.", err}
	}
	if err != nil {
		return &rawConfigStepError{rawConfigStepValidate, err.Error(), nil}
	}
	s.telemtPort = candidate.port
	s.telemtSettings = candidate.settings
	// A value the upstream reader rewrites never reaches the engine as written,
	// so the requested setting cannot be established for it.
	if err := validateCertifiedSettings(candidate.settings); err != nil {
		return &rawConfigStepError{rawConfigStepValidate, err.Error(), nil}
	}
	var mode struct{ Mode string }
	if err := s.readMTProxyLState(s.ctx, "mode --json", &mode); err != nil || mode.Mode != "manager" {
		return &rawConfigStepError{rawConfigStepRefuse, "MTProxyL did not confirm manager mode. The panel cannot apply settings for an external or unknown target.", err}
	}
	if err := s.checkMTProxyLGeneratedConfig(s.ctx); err != nil {
		return &rawConfigStepError{rawConfigStepRefuse, "MTProxyL did not confirm that it generates its engine configuration from settings. Check super-expert mode before saving.", err}
	}
	return nil
}

func (s *rawConfigSave) applyTelemt() error {
	// Retain the predecessor before the write, for the same reason the DNS path
	// does: an outcome nobody read can leave the new settings in place with no
	// copy of what to go back to, and this save deliberately does not restore
	// over a mutation that may still be running.
	if err := s.retainTelemtPredecessor(); err != nil {
		return err
	}
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		return s.telemtApplyFailure(rawConfigStepStore, "Failed to store the configuration on the server.", err)
	}
	if err := s.reloadMTProxyL(s.ctx); err != nil {
		return s.telemtApplyFailure(rawConfigStepReload, "MTProxyL could not regenerate its engine configuration from the saved settings.", err)
	}
	if err := s.verifyMTProxyLApplied(s.ctx); err != nil {
		return s.telemtApplyFailure(rawConfigStepVerify, "MTProxyL did not confirm that its generated configuration serves the requested listener and settings.", err)
	}
	if err := s.verifySavedText(s.ctx); err != nil {
		return s.telemtApplyFailure(rawConfigStepVerify, "The saved configuration could not be read back after the reload.", err)
	}
	s.discardTelemtPredecessor()
	return nil
}

// retainTelemtPredecessor keeps the settings file this save starts from, beside
// the live path, so a save whose outcome nobody read leaves the operator
// something to restore from.
func (s *rawConfigSave) retainTelemtPredecessor() error {
	if !s.existed {
		return nil
	}
	backup := s.telemtPredecessorPath()
	cmd := "cp -p " + ssh.EscapeShellArg(s.path) + " " + ssh.EscapeShellArg(backup)
	if _, stderr, code, err := s.client.RunSudoCommand(s.ctx, cmd); err != nil || code != 0 {
		return &rawConfigStepError{rawConfigStepStore, "Failed to retain the previous MTProxyL settings. Nothing was applied.", commandFailure("back up MTProxyL settings", code, stderr, err)}
	}
	return nil
}

func (s *rawConfigSave) telemtPredecessorPath() string { return s.path + rawConfigBackupSuffix }

// discardTelemtPredecessor removes the retained predecessor once the save is
// settled: the applied configuration is proven, or the previous one is back.
func (s *rawConfigSave) discardTelemtPredecessor() {
	if !s.existed {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), rawConfigCleanupBudget)
	defer cancel()
	if _, _, _, err := s.client.RunSudoCommand(ctx, "rm -f "+ssh.EscapeShellArg(s.telemtPredecessorPath())); err != nil {
		slog.Debug("failed to remove the retained MTProxyL predecessor", "error", err)
	}
}

// telemtApplyFailure decides what a failed apply step may do to the host. An
// observed failure restores the previous settings, as before. An outcome nobody
// read is different: the restart or the write may still be running, so restoring
// now would race it and could leave the service stopped. That case stops
// touching the host, keeps the material a later recovery needs and lets the
// response report the unknown outcome.
func (s *rawConfigSave) telemtApplyFailure(step, detail string, err error) error {
	stepErr := &rawConfigStepError{step: step, detail: detail, err: err}
	if ssh.CommandOutcomeUnknown(err) {
		return stepErr
	}
	return s.rollbackTelemt(stepErr)
}

func (s *rawConfigSave) readMTProxyLState(ctx context.Context, args string, into any) error {
	out, stderr, code, err := s.client.RunSudoCommand(ctx, mtproxyl.DefaultCLIPath+" "+args)
	if err != nil || code != 0 {
		return commandFailure("mtproxyl "+args, code, stderr, err)
	}
	if err := json.Unmarshal([]byte(out), into); err != nil {
		return fmt.Errorf("parse mtproxyl %s: %w", args, err)
	}
	return nil
}

func (s *rawConfigSave) checkMTProxyLGeneratedConfig(ctx context.Context) error {
	var state struct{ Active *bool }
	if err := s.readMTProxyLState(ctx, "superexpert status --json", &state); err != nil {
		return err
	}
	if state.Active == nil || *state.Active {
		return errors.New("MTProxyL did not confirm generated configuration")
	}
	return nil
}

type mtproxyStatus struct {
	Status string
	Mode   string
	Port   int
}

// The CLI reports the mode, reader-effective port and running state for the
// selected target in the same status observation, after manager regeneration.
func (s *rawConfigSave) readMTProxyLRunning(ctx context.Context) (mtproxyStatus, error) {
	var status mtproxyStatus
	if err := s.readMTProxyLState(ctx, "status --json", &status); err != nil {
		return status, err
	}
	if status.Status != "running" {
		return status, errors.New("MTProxyL did not report a running target")
	}
	return status, nil
}

// verifyMTProxyLApplied proves the requested state is the state that will
// serve: the target runs in manager mode, and the engine's own generated
// configuration names the requested listener and settings.
func (s *rawConfigSave) verifyMTProxyLApplied(ctx context.Context) error {
	if err := s.observeMTProxyLRunningTarget(ctx); err != nil {
		return err
	}
	return s.checkMTProxyLGeneratedConfig(ctx)
}

// observeMTProxyLRunningTarget reads the authoritative effect of a settings
// save without writing anything: the CLI's running state for the target, and the
// generated engine configuration, which is the file the engine starts with. The
// settings file and the CLI's status port are NOT that evidence — the status
// port is built from the reader's in-memory PROXY_PORT, so it keeps reporting
// the requested value even when a later render puts the listener elsewhere.
func (s *rawConfigSave) observeMTProxyLRunningTarget(ctx context.Context) error {
	status, err := s.readMTProxyLRunning(ctx)
	if err != nil {
		return err
	}
	if status.Mode != "manager" || status.Port != s.telemtPort {
		return errors.New("MTProxyL reported a different target or port")
	}
	rendered, err := s.readMTProxyLEngineConfig(ctx)
	if err != nil {
		return err
	}
	return rendered.certifies(s.telemtPort, s.telemtSettings)
}

// readMTProxyLEngineConfig obtains the engine's generated configuration.
// `mtproxyl config` prints the file engine_config_path resolves for the active
// backend (telemt.toml for the binary engine, config.toml for the docker one),
// so the panel reads the artifact the renderer wrote and the engine reads
// without guessing a path.
func (s *rawConfigSave) readMTProxyLEngineConfig(ctx context.Context) (renderedEngineConfig, error) {
	out, stderr, code, err := s.client.RunSudoCommand(ctx, mtproxyl.DefaultCLIPath+" config")
	if err != nil || code != 0 {
		return renderedEngineConfig{}, commandFailure("mtproxyl config", code, stderr, err)
	}
	return parseRenderedEngineConfig(out)
}

// renderedEngineConfig is the generated engine configuration, addressed by
// section and key, plus the explicit [[server.listeners]] blocks that supersede
// the legacy [server] listener fields.
type renderedEngineConfig struct {
	values    map[string]string
	listeners []map[string]string
}

// parseRenderedEngineConfig reads the generated configuration as the CLI prints
// it: one `key = value` per line, sections in brackets, lines indented.
func parseRenderedEngineConfig(out string) (renderedEngineConfig, error) {
	rendered := renderedEngineConfig{values: make(map[string]string)}
	section, listener := "", -1
	for line := range strings.SplitAfterSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if name, explicit, ok := renderedHeader(line); ok {
			section, listener = name, rendered.addListener(explicit)
			continue
		}
		if key, value, ok := renderedAssignment(line); ok {
			rendered.record(section, listener, key, value)
		}
	}
	if len(rendered.values) == 0 && len(rendered.listeners) == 0 {
		return renderedEngineConfig{}, errors.New("the engine's generated configuration could not be read")
	}
	return rendered, nil
}

// renderedHeader parses a section header, reporting whether it opens an array of
// tables (the [[server.listeners]] form) and whether the line is one at all.
func renderedHeader(line string) (name string, explicit bool, ok bool) {
	if !strings.HasPrefix(line, "[") {
		return "", false, false
	}
	return strings.TrimSpace(strings.Trim(line, "[]")), strings.HasPrefix(line, "[["), true
}

// renderedAssignment parses one `key = value` line, skipping comments and
// anything that is not an assignment.
func renderedAssignment(line string) (key, value string, ok bool) {
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	key, value, ok = strings.Cut(line, "=")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || key == "" {
		return "", "", false
	}
	return key, value, true
}

// addListener opens the array-of-tables entry a header introduces and answers the
// index that following assignments belong to (-1 outside such a block).
func (r *renderedEngineConfig) addListener(explicit bool) int {
	if !explicit {
		return -1
	}
	r.listeners = append(r.listeners, make(map[string]string))
	return len(r.listeners) - 1
}

// record stores one parsed assignment against its section, or against the open
// array-of-tables entry.
func (r *renderedEngineConfig) record(section string, listener int, key, value string) {
	if listener >= 0 {
		r.listeners[listener][key] = value
		return
	}
	r.values[section+"."+key] = value
}

// certifies reports whether the generated configuration names the requested
// listener and carries the requested value for every setting this panel
// certifies. A setting that the renderer or an override changed fails here,
// which is what keeps a settings save from proving a listener it does not serve.
func (r renderedEngineConfig) certifies(port int, settings map[string]string) error {
	if !r.namesListener(port) {
		return fmt.Errorf("the generated engine configuration does not name port %d as a listener", port)
	}
	for _, setting := range mtproxylCertifiedSettings {
		requested, present := settings[setting.assignment]
		if !present {
			continue
		}
		rendered, found := r.values[setting.section+"."+setting.key]
		if !found {
			return fmt.Errorf("the generated engine configuration does not carry %s.%s for %s", setting.section, setting.key, setting.assignment)
		}
		if !setting.matches(rendered, requested) {
			return fmt.Errorf("the generated engine configuration carries %s for %s, not the requested value", rendered, setting.assignment)
		}
	}
	return nil
}

// namesListener reports whether the engine will listen on port. Explicit
// listener blocks supersede the legacy [server] fields, so either form names
// the listener; a render that moved the listener names it in neither.
func (r renderedEngineConfig) namesListener(port int) bool {
	want := strconv.Itoa(port)
	if rendered, present := r.values["server.port"]; present && strings.Trim(rendered, "\"") == want {
		return true
	}
	for _, listener := range r.listeners {
		if strings.Trim(listener["port"], "\"") == want {
			return true
		}
	}
	return false
}

// mtproxylValueKind is how a certified setting is spelled in the generated
// configuration, so the comparison is a property of the declaration rather than
// a per-setting chain.
type mtproxylValueKind int

const (
	mtproxylToken mtproxylValueKind = iota
	mtproxylHostPort
)

// mtproxylCertifiedSetting is one setting a save proves against the generated
// engine configuration: the assignment read from settings.conf, the place the
// renderer writes it, and how it is spelled there.
type mtproxylCertifiedSetting struct {
	assignment string
	section    string
	key        string
	kind       mtproxylValueKind
	// boolLiteral marks a setting upstream normalises to 'true'/'false', so any
	// other spelling is replaced before the engine sees it.
	boolLiteral bool
}

// mtproxylCertifiedSettings declares the certified settings. Adding one is a row
// here, not another comparison.
var mtproxylCertifiedSettings = []mtproxylCertifiedSetting{
	{"PROXY_PROTOCOL", "server", "proxy_protocol", mtproxylToken, true},
	{"PROXY_DOMAIN", "censorship", "tls_domain", mtproxylToken, false},
	{"PROXY_METRICS_PORT", "server", "metrics_listen", mtproxylHostPort, false},
	{"PROXY_API_PORT", "server.api", "listen", mtproxylHostPort, false},
	{"MASKING_ENABLED", "censorship", "mask", mtproxylToken, true},
	{"MASKING_PORT", "censorship", "mask_port", mtproxylToken, false},
}

// matches compares the rendered value with the requested one.
func (s mtproxylCertifiedSetting) matches(rendered, requested string) bool {
	value := strings.Trim(rendered, "\"")
	if s.kind == mtproxylHostPort {
		return strings.HasSuffix(value, ":"+requested)
	}
	return value == requested
}

// validateCertifiedSettings refuses a certified setting whose value the
// upstream reader would rewrite before the engine ever sees it, so the panel
// never reports a requested setting that cannot take effect.
func validateCertifiedSettings(settings map[string]string) error {
	for _, setting := range mtproxylCertifiedSettings {
		value, present := settings[setting.assignment]
		if !present || !setting.boolLiteral {
			continue
		}
		if value != "true" && value != "false" {
			return fmt.Errorf("%s reads only 'true' or 'false'; MTProxyL would replace %q with a different value, so the requested setting would not be applied. Nothing was applied.", setting.assignment, value)
		}
	}
	return nil
}

// rollbackTelemt restores the previous settings file and restarts the engine.
func (s *rawConfigSave) rollbackTelemt(applyErr error) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), rawConfigRecoveryBudget)
	defer cancel()
	var rollbackErrs []error
	if err := s.restoreSavedFile(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if err := s.reloadMTProxyL(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("regenerate the engine configuration from the previous settings: %w", err))
	} else if _, err := s.readMTProxyLRunning(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("verify the proxy after the restore: %w", err))
	}
	if len(rollbackErrs) > 0 {
		return &rawConfigStepError{rawConfigStepRollback, "The new configuration could not be verified and the previous one could not be restored; check the proxy service on the server.", errors.Join(append([]error{applyErr}, rollbackErrs...)...)}
	}
	s.discardTelemtPredecessor()
	return applyErr
}

func (s *rawConfigSave) reloadMTProxyL(ctx context.Context) error {
	_, stderr, code, err := s.client.RunSudoCommand(ctx, mtproxyl.DefaultCLIPath+" restart")
	if err != nil || code != 0 {
		return commandFailure("mtproxyl restart", code, stderr, err)
	}
	return nil
}

var (
	// Order matters: the reader tries single quotes, double quotes, then
	// unquoted non-space text. Only strip the quotes of a matched quoted form.
	mtproxylSettingsLine          = regexp.MustCompile(`^([A-Z_][A-Z0-9_]*)=(?:'([^']*)'|"([^"]*)"|([^[:space:]]*))$`)
	mtproxylDecimal               = regexp.MustCompile(`^[0-9]+$`)
	errMTProxyLUnmanagedCandidate = errors.New("settings select an unmanaged target")
)

// mtproxyCandidate is the reader's view of a candidate settings text: the
// assignments it consumes and the port it will use.
type mtproxyCandidate struct {
	settings map[string]string
	port     int
}

// MTProxyL's load_settings reads LF-terminated lines and the last assignment
// wins. Never normalize the uploaded bytes or certify an assignment it skips.
func parseMTProxyLSettings(text []byte) (mtproxyCandidate, error) {
	settings := make(map[string]string)
	for line := range strings.SplitAfterSeq(string(text), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		terminated, ok := strings.CutSuffix(line, "\n")
		if !ok {
			return mtproxyCandidate{}, errors.New("Terminate the final MTProxyL settings assignment with a newline. Nothing was applied.")
		}
		match := mtproxylSettingsLine.FindStringSubmatch(terminated)
		if match == nil || strings.ContainsAny(terminated, "\r\x00") {
			return mtproxyCandidate{}, errors.New("The text contains a line MTProxyL cannot read as a settings assignment. Use KEY='value' assignments with LF line endings. Nothing was applied.")
		}
		settings[match[1]] = match[2] + match[3] + match[4]
	}
	port, err := validateMTProxyLTarget(settings)
	if err != nil {
		return mtproxyCandidate{}, err
	}
	return mtproxyCandidate{settings: settings, port: port}, nil
}

func validateMTProxyLTarget(settings map[string]string) (int, error) {
	if len(settings) == 0 {
		return 0, errors.New("The text contains no MTProxyL settings assignments. Nothing was applied.")
	}
	if mode, present := settings["MTPROXYL_MODE"]; present && mode != "manager" {
		return 0, errMTProxyLUnmanagedCandidate
	}
	if manual, present := settings["SUPEREXPERT_ENABLED"]; present && manual != "false" {
		return 0, errMTProxyLUnmanagedCandidate
	}
	port := 443 // upstream default for an omitted PROXY_PORT
	for _, key := range []string{"PROXY_PORT", "PROXY_METRICS_PORT", "PROXY_API_PORT", "MASKING_PORT", "VLESS_PORT", "SELFMASK_NGINX_BACKEND_PORT", "WEB_PUBLIC_PORT", "WEB_LISTEN_PORT", "WEB_TLS_PORT", "WEB_MTPROXY_PORT"} {
		if value, present := settings[key]; present {
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil || n == 0 || !mtproxylDecimal.MatchString(value) {
				return 0, fmt.Errorf("%s must be a decimal port from 1 to 65535. MTProxyL would replace it with a default. Nothing was applied.", key)
			}
			if key == "PROXY_PORT" {
				port = int(n)
			}
		}
	}
	return port, nil
}
