package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
)

// precheckTelemt checks the candidate that restart will read as well as the
// current target. A settings save must not switch to an external or manual engine.
func (s *rawConfigSave) precheckTelemt() error {
	port, err := parseMTProxyLSettings(s.text)
	if errors.Is(err, errMTProxyLUnmanagedCandidate) {
		return &rawConfigStepError{rawConfigStepRefuse, "The text selects an external or manually configured MTProxyL engine, so the panel cannot apply it.", err}
	}
	if err != nil {
		return &rawConfigStepError{rawConfigStepValidate, err.Error(), nil}
	}
	s.telemtPort = port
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
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepStore, "Failed to store the configuration on the server.", err})
	}
	if err := s.reloadMTProxyL(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepReload, "MTProxyL could not regenerate its engine configuration from the saved settings.", err})
	}
	if err := s.verifyMTProxyLApplied(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepVerify, "MTProxyL did not confirm the running settings-managed target and requested port after the reload.", err})
	}
	if err := s.verifySavedText(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepVerify, "The saved configuration could not be read back after the reload.", err})
	}
	return nil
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

func (s *rawConfigSave) verifyMTProxyLApplied(ctx context.Context) error {
	status, err := s.readMTProxyLRunning(ctx)
	if err != nil {
		return err
	}
	if status.Mode != "manager" || status.Port != s.telemtPort {
		return errors.New("MTProxyL reported a different target or port")
	}
	return s.checkMTProxyLGeneratedConfig(ctx)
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

// MTProxyL's load_settings reads LF-terminated lines and the last assignment
// wins. Never normalize the uploaded bytes or certify an assignment it skips.
func parseMTProxyLSettings(text []byte) (int, error) {
	settings := make(map[string]string)
	for line := range strings.SplitAfterSeq(string(text), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		terminated, ok := strings.CutSuffix(line, "\n")
		if !ok {
			return 0, errors.New("Terminate the final MTProxyL settings assignment with a newline. Nothing was applied.")
		}
		match := mtproxylSettingsLine.FindStringSubmatch(terminated)
		if match == nil || strings.ContainsAny(terminated, "\r\x00") {
			return 0, errors.New("The text contains a line MTProxyL cannot read as a settings assignment. Use KEY='value' assignments with LF line endings. Nothing was applied.")
		}
		settings[match[1]] = match[2] + match[3] + match[4]
	}
	return validateMTProxyLTarget(settings)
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
