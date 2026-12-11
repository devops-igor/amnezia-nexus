package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Raw-save steps, named in the error the operator receives. A step that cannot
// be completed refuses the save instead of answering OK.
const (
	rawConfigStepValidate = "validate"
	rawConfigStepStore    = "store"
	rawConfigStepApply    = "apply"
	rawConfigStepReload   = "reload"
	rawConfigStepVerify   = "verify"
	rawConfigStepRefuse   = "refuse"
	rawConfigStepRollback = "rollback"
)

// Raw-save budgets. The router's response deadline is what a caller can wait
// for, so the foreground apply/verify work gives up early enough to run bounded
// recovery, staging cleanup and the response itself inside it. Recovery and
// cleanup derive their context with WithoutCancel, so they still run after the
// foreground deadline has passed.
const (
	rawConfigResponseBudget = 300 * time.Second
	rawConfigRecoveryBudget = 30 * time.Second
	rawConfigCleanupBudget  = 15 * time.Second
	rawConfigResponseMargin = 15 * time.Second
)

// rawConfigForegroundBudget is the time one foreground apply/verify phase gets
// before it gives up and leaves the bounded recovery to run. It is a variable so
// a test can exercise a stalled remote operation without waiting out the real
// budget.
var rawConfigForegroundBudget = rawConfigResponseBudget - rawConfigRecoveryBudget -
	rawConfigCleanupBudget - rawConfigResponseMargin

// rawConfigStepError names the raw-save step that could not be completed. detail
// is a fixed operator-facing sentence; remote command output is only logged, so
// the response cannot carry text observed on the node.
type rawConfigStepError struct {
	step   string
	detail string
	err    error
}

func (e *rawConfigStepError) Error() string { return e.step + ": " + e.detail }

func (e *rawConfigStepError) Unwrap() error { return e.err }

// rawConfigSave is one raw configuration save against an exclusive remote lock.
// The save is a no-op when the requested text is already the applied file; any
// other save validates, applies, reloads and verifies, and restores the previous
// configuration when a later step fails.
type rawConfigSave struct {
	ctx        context.Context
	client     ssh.SSHClient
	protocol   string
	path       string
	previous   []byte
	existed    bool
	text       []byte
	telemtPort int // candidate port as consumed by the MTProxyL reader
	// telemtSettings is the candidate as the MTProxyL reader consumes it, which
	// is what the generated engine configuration is compared against.
	telemtSettings map[string]string
}

// saveRawServerConfig overwrites a protocol's configuration file through its own
// apply path. The raw path is reached for dns and telemt (and for a protocol
// whose manager is absent), so a save the service cannot apply is refused rather
// than answered OK, and repeating the applied text causes no write or reload.
func (h *Handlers) saveRawServerConfig(
	w http.ResponseWriter,
	r *http.Request,
	client ssh.SSHClient,
	server *models.Server,
	req models.ServerConfigSaveRequest,
) {
	ctx := r.Context()
	configPath, ok := models.ConfigPathForProtocol(req.Protocol)
	if !ok {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}

	// The foreground phase runs under its own deadline: a stalled restart or
	// Docker operation must not outlive the response budget while holding the
	// remote lock, and the caller must get a bounded outcome instead of an
	// abandoned request. Recovery and cleanup derive from WithoutCancel, so they
	// still run once this deadline has passed, and the lock release is
	// independent of it.
	opCtx, cancel := context.WithTimeout(ctx, rawConfigForegroundBudget)
	defer cancel()

	unlock, err := awg.AcquireRemoteServerLock(opCtx, client, serverMutationLockResource(server.ID))
	if err != nil {
		h.writeRawConfigBeforeMutationError(w, server.ID, err,
			"save_failed", "Failed to acquire the remote lock for this configuration save")
		return
	}
	defer unlock()

	save, err := newRawConfigSave(opCtx, client, configPath, req)
	if err != nil {
		h.writeRawConfigBeforeMutationError(w, server.ID, err,
			"read_failed", "Failed to read the current configuration before saving")
		return
	}
	converged, err := save.alreadyApplied()
	if err != nil {
		if !h.writeRawConfigSaveErrorForStep(w, server.ID, err) {
			h.writeRawConfigBeforeMutationError(w, server.ID, err,
				"read_failed", "Failed to read the configuration the service currently applies")
		}
		return
	}
	if converged {
		// The requested state is already applied: no write and no reload, so a
		// repeated save cannot interrupt the service.
		h.audit(r, "server.config_save", map[string]any{"server_id": server.ID, "protocol": req.Protocol, "applied": false})
		h.JSONOK(w)
		return
	}
	if err := save.apply(); err != nil {
		h.writeRawConfigSaveError(w, server.ID, err)
		return
	}

	h.audit(r, "server.config_save", map[string]any{"server_id": server.ID, "protocol": req.Protocol, "applied": true})
	h.JSONOK(w)
}

// newRawConfigSave reads the applied state a save starts from.
func newRawConfigSave(ctx context.Context, client ssh.SSHClient, configPath string, req models.ServerConfigSaveRequest) (*rawConfigSave, error) {
	protocol := models.NormalizeProtocol(req.Protocol)
	previous, existed, err := readRawConfigFile(ctx, client, configPath, protocol == "dns" || protocol == "telemt")
	if err != nil {
		return nil, err
	}
	return &rawConfigSave{
		ctx:      ctx,
		client:   client,
		protocol: protocol,
		path:     configPath,
		previous: previous,
		existed:  existed,
		text:     []byte(req.Config),
	}, nil
}

// alreadyApplied reports whether a save would change nothing. A saved file that
// matches the request is not proof for a service that has to be reloaded: an
// earlier panel wrote this file without applying it, and a failed apply whose
// restore also failed leaves it holding text the service never read. A repeat is
// therefore a no-op only when a completed, verified save recorded this exact
// text and the target still serves it; DNS additionally needs the container
// copy, because a rebuilt container starts from its image until the file is
// copied in again.
func (s *rawConfigSave) alreadyApplied() (bool, error) {
	if !s.existed {
		return false, nil
	}
	if !bytes.Equal(s.previous, s.text) {
		return false, nil
	}
	if !s.reloadsService() {
		return true, nil
	}
	recorded, err := s.appliedRecordMatches()
	if err != nil {
		return false, err
	}
	if !recorded {
		return false, nil
	}
	if s.protocol == "dns" {
		return s.appliedTextMatches()
	}
	return s.telemtRepeatStillServes()
}

// telemtRepeatStillServes proves an identical save may be acknowledged without
// writing: the recorded text is applied AND the target still serves it. The
// digest records that this text was applied once; it cannot record that the
// target is still running, so a repeat proves the current target first. Nothing
// is written or restarted on this path.
func (s *rawConfigSave) telemtRepeatStillServes() (bool, error) {
	if err := s.precheckTelemt(); err != nil {
		return false, err
	}
	if err := s.observeMTProxyLRunningTarget(s.ctx); err != nil {
		return false, &rawConfigStepError{rawConfigStepVerify, "The recorded MTProxyL configuration is no longer confirmed by the running target, so the saved settings are not proven to be applied.", err}
	}
	return true, nil
}

// apply runs the protocol-specific validate/apply/reload/verify transaction. For
// a reloaded service the record of the last verified save is withdrawn before
// anything live changes and written again only after verification, so every
// interrupted or failed attempt leaves a repeat that applies again.
func (s *rawConfigSave) apply() error {
	if !s.reloadsService() {
		// A raw save for a protocol whose manager is not wired keeps its previous
		// behavior: write the file and prove the write landed.
		return s.applyFileOnly()
	}
	if s.protocol == "telemt" {
		// Refusals that need no remote write come first, so a rejected save
		// leaves the host exactly as it was.
		if err := s.precheckTelemt(); err != nil {
			return err
		}
	}
	if err := s.withdrawAppliedRecord(); err != nil {
		return &rawConfigStepError{rawConfigStepStore, "Failed to prepare the configuration save on the server.", err}
	}
	var err error
	if s.protocol == "dns" {
		err = s.applyDNS()
	} else {
		err = s.applyTelemt()
	}
	if err != nil {
		return err
	}
	s.recordApplied()
	return nil
}

// reloadsService reports whether the raw save must apply the text to a running
// service rather than only store it.
func (s *rawConfigSave) reloadsService() bool {
	return s.protocol == "dns" || s.protocol == "telemt"
}

// rawConfigAppliedSuffix names the record of the last verified save, kept beside
// the configuration file. It holds the SHA-256 of the text that save applied.
const rawConfigAppliedSuffix = ".nexus-applied"

func (s *rawConfigSave) appliedRecordPath() string { return s.path + rawConfigAppliedSuffix }

func (s *rawConfigSave) appliedDigest() string {
	sum := sha256.Sum256(s.text)
	digest := hex.EncodeToString(sum[:])
	if s.protocol == "telemt" {
		// An older save could record a digest even when MTProxyL ignored the
		// requested setting. Do not reuse that record as proof of application.
		return "telemt-v2:" + digest
	}
	return digest
}

// appliedRecordMatches reports whether the last verified save applied exactly
// the requested text.
func (s *rawConfigSave) appliedRecordMatches() (bool, error) {
	content, exists, err := readRawConfigFile(s.ctx, s.client, s.appliedRecordPath(), true)
	if err != nil || !exists {
		return false, err
	}
	return strings.TrimSpace(string(content)) == s.appliedDigest(), nil
}

func (s *rawConfigSave) withdrawAppliedRecord() error {
	_, stderr, code, err := s.client.RunSudoCommand(s.ctx, "rm -f "+ssh.EscapeShellArg(s.appliedRecordPath()))
	if err != nil || code != 0 {
		return commandFailure("rm", code, stderr, err)
	}
	return nil
}

// recordApplied stores the record after a verified save. The configuration is
// already applied when this runs, so a failure only costs one more apply on the
// next identical save and is logged rather than reported as a failed save.
func (s *rawConfigSave) recordApplied() {
	if err := s.client.UploadSudoFile(s.ctx, s.appliedRecordPath(), []byte(s.appliedDigest()+"\n"), 0644); err != nil {
		slog.Warn("failed to record the verified raw configuration save; the next identical save will apply again", "path", s.appliedRecordPath(), "error", err)
	}
}

// readRawConfigText reads the exact bytes of a remote file. A plain `cat`
// through the command transport loses leading and trailing whitespace (the
// session trims stdout), so an ordinary configuration ending in a newline would
// never compare equal to the text that was uploaded. The bytes are therefore
// read through base64, whose output survives trimming unchanged; the command
// itself is built by the caller so the same read works on the host and inside a
// container. The global command-output contract is unchanged.
func readRawConfigText(ctx context.Context, client ssh.SSHClient, command string) ([]byte, error) {
	out, stderr, code, err := client.RunSudoCommand(ctx, command)
	if err != nil || code != 0 {
		return nil, commandFailure("read configuration bytes", code, stderr, err)
	}
	content, decodeErr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(out), ""))
	if decodeErr != nil {
		return nil, fmt.Errorf("decode the configuration bytes read back from the server: %w", decodeErr)
	}
	return content, nil
}

// rawConfigReadCommand is the byte-preserving read of a path on the host.
func rawConfigReadCommand(path string) string {
	return "base64 " + ssh.EscapeShellArg(path)
}

// readRawConfigFile returns the applied configuration text, or an absent marker
// when the path does not exist yet.
func readRawConfigFile(ctx context.Context, client ssh.SSHClient, path string, exact bool) ([]byte, bool, error) {
	exists, err := client.FileExists(ctx, path)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	var content []byte
	if exact {
		content, err = readRawConfigText(ctx, client, rawConfigReadCommand(path))
	} else {
		content, err = client.DownloadSudoFile(ctx, path)
	}
	return content, err == nil, err
}

// applyFileOnly writes the file and verifies the saved bytes; it performs no
// service reload because no manager owns this protocol's activation.
func (s *rawConfigSave) applyFileOnly() error {
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		return &rawConfigStepError{rawConfigStepStore, "Failed to store the configuration on the server.", err}
	}
	if err := s.verifySavedText(s.ctx); err != nil {
		return &rawConfigStepError{rawConfigStepVerify, "The saved configuration could not be read back from the server.", err}
	}
	return nil
}

// restoreSavedFile puts the pre-save bytes back, or removes the file when it did
// not exist before, so the stored state matches what the service reads.
func (s *rawConfigSave) restoreSavedFile(ctx context.Context) error {
	if s.existed {
		if err := s.client.UploadSudoFile(ctx, s.path, s.previous, rawConfigMode(s.protocol)); err != nil {
			return fmt.Errorf("restore the saved configuration file: %w", err)
		}
		return nil
	}
	_, stderr, code, err := s.client.RunSudoCommand(ctx, "rm -f "+ssh.EscapeShellArg(s.path))
	if err != nil || code != 0 {
		return fmt.Errorf("remove the saved configuration file: %w", commandFailure("rm", code, stderr, err))
	}
	return nil
}

// verifySavedText proves the stored file holds exactly the requested text.
func (s *rawConfigSave) verifySavedText(ctx context.Context) error {
	content, existed, err := readRawConfigFile(ctx, s.client, s.path, s.reloadsService())
	if err != nil {
		return fmt.Errorf("read the saved configuration back: %w", err)
	}
	if !existed {
		return errors.New("the saved configuration file is missing after the save")
	}
	if !bytes.Equal(content, s.text) {
		return errors.New("the saved configuration does not match the requested text")
	}
	return nil
}

// commandFailure reports a failed remote command without carrying its output to
// the operator; the output is part of the logged error instead.
func commandFailure(what string, code int, stderr string, err error) error {
	failures := []error{fmt.Errorf("%s exited with code %d", what, code)}
	if message := strings.TrimSpace(stderr); message != "" {
		failures = append(failures, errors.New(message))
	}
	if err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// rawConfigOutcomeUnknown reports whether a failed save left the remote state
// unknown instead of definitively unchanged. The classification itself lives in
// the transport package, because the same three outcomes are what the remote
// lock helper must distinguish; this wrapper only adds the save's vocabulary.
func rawConfigOutcomeUnknown(err error) bool {
	return ssh.CommandOutcomeUnknown(err)
}

// rawConfigAttempted names the operation an unconfirmed save was performing, so
// the operator is told what was attempted rather than only that something
// failed. It is a fixed vocabulary: no remote output reaches the response.
var rawConfigAttempted = map[string]string{
	rawConfigStepStore:  "writing the configuration file",
	rawConfigStepApply:  "applying the configuration to the service",
	rawConfigStepReload: "restarting the service with the new configuration",
	rawConfigStepVerify: "verifying the configuration the service would serve",
}

// rawConfigAttemptedDetail describes what the save was doing when its outcome
// became unknown.
func rawConfigAttemptedDetail(step string) string {
	switch {
	case step == rawConfigStepRollback:
		return "The configuration save was interrupted while restoring the previous configuration, so neither the new nor the old settings could be confirmed. Recovery material was retained; check the server before saving again."
	case step != "":
		if action, ok := rawConfigAttempted[step]; ok {
			return "The save stopped while " + action + " and the server did not confirm what happened, so the configuration may or may not be in effect. Recovery material was retained on the server; check it before saving again."
		}
	}
	return "The configuration save was interrupted before its outcome was known, so the server may still be applying it. Check the server before saving again."
}

// rawConfigBeforeMutationDetail is the answer for an outcome nobody read before
// anything was written. The request timed out, but the configuration did not
// change, and the operator must not be told otherwise.
const rawConfigBeforeMutationDetail = "The save stopped before changing the configuration: the server did not answer in time. Nothing was written, so retry once the server responds."

// rawConfigStepResponse is the answer a failed raw-save step produces.
type rawConfigStepResponse struct {
	status int
	code   string
}

// rawConfigStepResponses declares the step vocabulary as data. A step added to
// the constants above lands here once; a chain of comparisons at the response
// site would leave the next step falling through to a neighboring step's
// answer, and for a terminal step the neighbor is the success-looking one.
// Steps without an entry answer the generic store/apply failure.
var rawConfigStepResponses = map[string]rawConfigStepResponse{
	rawConfigStepValidate: {http.StatusBadRequest, "validation_failed"},
	rawConfigStepRefuse:   {http.StatusConflict, "apply_refused"},
	rawConfigStepReload:   {http.StatusInternalServerError, "reload_failed"},
	rawConfigStepVerify:   {http.StatusInternalServerError, "verify_failed"},
}

// rawConfigStepFailedResponse returns the declared answer for a step.
func rawConfigStepFailedResponse(step string) rawConfigStepResponse {
	if response, ok := rawConfigStepResponses[step]; ok {
		return response
	}
	return rawConfigStepResponse{http.StatusInternalServerError, "save_failed"}
}

// writeRawConfigSaveError maps a raw-save failure to its response: the fixed
// remote-lock refusal first, then an interrupted save, then the step that could
// not be completed. Details are fixed sentences, never remote output.
func (h *Handlers) writeRawConfigSaveError(w http.ResponseWriter, serverID int64, err error) {
	if h.writeRemoteLockRefusalError(w, serverID, err) {
		return
	}
	var stepErr *rawConfigStepError
	step := ""
	if errors.As(err, &stepErr) {
		step = stepErr.step
	}
	if rawConfigOutcomeUnknown(err) {
		slog.Warn("raw configuration save ended with an unknown outcome", "server_id", serverID, "step", step, "error", err)
		h.JSONError(w, http.StatusGatewayTimeout, "apply_timeout", rawConfigAttemptedDetail(step))
		return
	}
	if stepErr == nil {
		slog.Error("raw configuration save failed", "server_id", serverID, "error", err)
		h.JSONError(w, http.StatusInternalServerError, "save_failed", "Failed to save config")
		return
	}
	slog.Warn("raw configuration save refused", "server_id", serverID, "step", step, "error", err)
	response := rawConfigStepFailedResponse(step)
	h.JSONError(w, response.status, response.code, stepErr.detail)
}

// writeRawConfigSaveErrorForStep answers an error that carries a save step and
// reports whether it did. A caller that also has a pre-mutation answer keeps it
// for the errors that carry no step.
func (h *Handlers) writeRawConfigSaveErrorForStep(w http.ResponseWriter, serverID int64, err error) bool {
	var stepErr *rawConfigStepError
	if !errors.As(err, &stepErr) {
		return false
	}
	h.writeRawConfigSaveError(w, serverID, err)
	return true
}

// writeRawConfigBeforeMutationError answers a save that stopped before it
// changed anything: the lock was not acquired, or the state it starts from could
// not be read. An outcome nobody read is still a bounded timeout, but the answer
// must not carry the interrupted-save sentence, because no configuration was
// written.
func (h *Handlers) writeRawConfigBeforeMutationError(w http.ResponseWriter, serverID int64, err error, code, detail string) {
	if h.writeRemoteLockRefusalError(w, serverID, err) {
		return
	}
	if rawConfigOutcomeUnknown(err) {
		slog.Warn("raw configuration save stopped before changing the configuration", "server_id", serverID, "error", err)
		h.JSONError(w, http.StatusGatewayTimeout, "apply_timeout", rawConfigBeforeMutationDetail)
		return
	}
	slog.Warn("raw configuration save refused", "server_id", serverID, "error", err)
	h.JSONError(w, http.StatusInternalServerError, code, detail)
}
