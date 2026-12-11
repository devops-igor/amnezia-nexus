package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
)

// precheckTelemt refuses, before any remote write, text MTProxyL's settings
// reader would ignore and a host whose engine does not read the settings file.
func (s *rawConfigSave) precheckTelemt() error {
	if err := validateMTProxyLSettings(s.text); err != nil {
		return &rawConfigStepError{rawConfigStepValidate, "The text is not in the settings format MTProxyL reads (KEY='value' assignments, comments and blank lines), so nothing was applied.", err}
	}
	return s.refuseMTProxyLManualConfig()
}

// applyTelemt writes the settings file, then restarts the engine through the
// CLI, which rebuilds its configuration from that file, and verifies the engine
// is running. precheckTelemt has already accepted the text.
func (s *rawConfigSave) applyTelemt() error {
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepStore, "Failed to store the configuration on the server.", err})
	}
	if err := s.reloadMTProxyL(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepReload, "MTProxyL could not regenerate its engine configuration from the saved settings.", err})
	}
	if err := s.verifyMTProxyLRunning(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepVerify, "The proxy did not report a running state after the configuration was applied.", err})
	}
	if err := s.verifySavedText(s.ctx); err != nil {
		return s.rollbackTelemt(&rawConfigStepError{rawConfigStepVerify, "The saved configuration could not be read back after the reload.", err})
	}
	return nil
}

// refuseMTProxyLManualConfig refuses a save the engine would not read. The
// settings file is the engine's source only in MTProxyL's manager mode without
// super-expert mode: a reanimator target keeps its own configuration, and
// super-expert mode copies an operator-owned file in place of the generated one.
func (s *rawConfigSave) refuseMTProxyLManualConfig() error {
	var mode struct {
		Mode string `json:"mode"`
	}
	if s.readMTProxyLJSON(" mode --json", &mode) && mode.Mode != "" && mode.Mode != "manager" {
		return &rawConfigStepError{rawConfigStepRefuse, "MTProxyL is managing an existing proxy in reanimator mode, whose configuration is not built from these settings, so a settings save cannot be applied by the panel.", nil}
	}
	var superexpert struct {
		Active bool `json:"active"`
	}
	if s.readMTProxyLJSON(" superexpert status --json", &superexpert) && superexpert.Active {
		return &rawConfigStepError{rawConfigStepRefuse, "The engine configuration is managed manually in MTProxyL super-expert mode, so a settings save cannot be applied by the panel. Edit the engine configuration in that mode, or turn the mode off first.", nil}
	}
	return nil
}

// readMTProxyLJSON decodes one of the CLI's machine-readable state commands. An
// older CLI without the command cannot be in the state it reports, so an
// unavailable probe is treated as absent rather than refusing every save.
func (s *rawConfigSave) readMTProxyLJSON(args string, into any) bool {
	out, stderr, code, err := s.client.RunSudoCommand(s.ctx, mtproxyl.DefaultCLIPath+args)
	if err != nil || code != 0 {
		slog.Debug("MTProxyL state unavailable", "command", args, "code", code, "stderr", strings.TrimSpace(stderr), "error", err)
		return false
	}
	if unmarshalErr := json.Unmarshal([]byte(strings.TrimSpace(out)), into); unmarshalErr != nil {
		slog.Debug("MTProxyL state is not JSON", "command", args, "error", unmarshalErr)
		return false
	}
	return true
}

// rollbackTelemt restores the previous settings file and restarts the engine from
// it, so a failed apply does not leave a stored file the engine never read.
func (s *rawConfigSave) rollbackTelemt(applyErr error) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 30*time.Second)
	defer cancel()
	var rollbackErrs []error
	if err := s.restoreSavedFile(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if err := s.reloadMTProxyL(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("regenerate the engine configuration from the previous settings: %w", err))
	} else if err := s.verifyMTProxyLRunning(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("verify the proxy after the restore: %w", err))
	}
	if len(rollbackErrs) > 0 {
		return &rawConfigStepError{rawConfigStepRollback, "The new configuration was not applied and the previous one could not be restored; check the proxy service on the server.", errors.Join(append([]error{applyErr}, rollbackErrs...)...)}
	}
	return applyErr
}

// reloadMTProxyL restarts the engine through the CLI. In manager mode the
// restart path rebuilds the engine configuration from the settings file before
// launching it, and its exit status reflects that launch; a hot reload would
// report success while keys the engine reads only at start stayed unapplied.
func (s *rawConfigSave) reloadMTProxyL(ctx context.Context) error {
	_, stderr, code, err := s.client.RunSudoCommand(ctx, mtproxyl.DefaultCLIPath+" restart")
	if err != nil || code != 0 {
		return commandFailure("mtproxyl restart", code, stderr, err)
	}
	return nil
}

// verifyMTProxyLRunning reads the CLI's own machine state: the proxy must report
// the running status after the regeneration step.
func (s *rawConfigSave) verifyMTProxyLRunning(ctx context.Context) error {
	out, stderr, code, err := s.client.RunSudoCommand(ctx, mtproxyl.DefaultCLIPath+" status --json")
	if err != nil || code != 0 {
		return commandFailure("mtproxyl status", code, stderr, err)
	}
	var status struct {
		Status string `json:"status"`
	}
	if unmarshalErr := json.Unmarshal([]byte(strings.TrimSpace(out)), &status); unmarshalErr != nil {
		return fmt.Errorf("parse mtproxyl status: %w", unmarshalErr)
	}
	if status.Status != "running" {
		return fmt.Errorf("the proxy reports status %q after the reload", status.Status)
	}
	return nil
}

// mtproxylSettingsLine mirrors the three assignment forms MTProxyL's own
// load_settings accepts; every other non-comment line is ignored by that reader,
// so accepting it here would report a save the service never applies.
var mtproxylSettingsLine = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=('[^']*'|"[^"]*"|\S*)$`)

// validateMTProxyLSettings checks the text against MTProxyL's settings grammar.
// The CLI has no standalone validator: this is the pattern its reader applies.
func validateMTProxyLSettings(text []byte) error {
	lines := strings.Split(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n")
	assignments := 0
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !mtproxylSettingsLine.MatchString(line) {
			return fmt.Errorf("line %d is not a KEY='value' assignment the settings reader accepts", index+1)
		}
		assignments++
	}
	if assignments == 0 {
		return errors.New("the text contains no settings assignments")
	}
	return nil
}
