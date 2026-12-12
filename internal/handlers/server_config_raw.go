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

// rawConfigDNSProtocol is the one protocol this transaction owns. A DNS save
// changes a file a container reads and must be restarted to apply, so the save is
// refused unless the service itself validates and then serves the submitted
// text. Every other raw save keeps its existing write-only behavior, and no
// protocol outside this one gains a lock, a restart or a verification step.
const rawConfigDNSProtocol = "dns"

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

const (
	// rawConfigResponseBudget bounds a raw save whose request carries no deadline
	// of its own. It is the socket-write limit the server applies, so it is the
	// widest budget any caller can observe.
	rawConfigResponseBudget = 300 * time.Second
	// rawConfigMinReserve keeps a scaled-down budget from leaving no room for the
	// recovery, cleanup and reply that follow the foreground work.
	rawConfigMinReserve = 30 * time.Millisecond
	// rawConfigMaxReserve caps what the reserve takes from a long budget, so the
	// foreground phase keeps the time an ordinary Docker restart and inspection
	// need.
	rawConfigMaxReserve = 20 * time.Second
)

// rawConfigBudget is the application's own share of the request budget: what the
// foreground apply and verification may spend, and what remains for the bounded
// recovery, the staging cleanup, the remote lock release and the reply.
//
// It is derived from the request's own deadline because that is what the caller
// waits for. The routed context is shorter than the socket-write limit, so a
// fixed nominal budget spent the caller's whole deadline on foreground work and
// then began its recovery after that deadline had already expired, leaving the
// remote lock occupied and the promised structured response late.
type rawConfigBudget struct {
	foreground time.Duration
	recovery   time.Duration
	cleanup    time.Duration
	release    time.Duration
	// margin is reserved for writing the response itself; no phase spends it,
	// which is what keeps the answer inside the caller's deadline.
	margin time.Duration
}

// newRawConfigBudget splits the request's remaining budget so every phase that
// follows the foreground work still has time inside it.
func newRawConfigBudget(ctx context.Context) rawConfigBudget {
	total := rawConfigResponseBudget
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < total {
			total = remaining
		}
	}
	if total <= 0 {
		total = rawConfigMinReserve
	}
	reserve := total / 3
	if reserve < rawConfigMinReserve {
		reserve = rawConfigMinReserve
	}
	if reserve > rawConfigMaxReserve {
		reserve = rawConfigMaxReserve
	}
	if reserve >= total {
		reserve = total / 2
	}
	share := reserve / 6
	return rawConfigBudget{
		foreground: total - reserve,
		recovery:   reserve - 3*share,
		cleanup:    share,
		release:    share,
		margin:     share,
	}
}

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

// rawConfigSave is one DNS configuration save against an exclusive remote lock.
// The save is a no-op when the requested text is already applied and verified;
// any other save validates, applies, reloads and verifies, and restores the
// previous configuration when a later step fails.
type rawConfigSave struct {
	ctx      context.Context
	client   ssh.SSHClient
	protocol string
	path     string
	previous []byte
	existed  bool
	text     []byte
	budget   rawConfigBudget
}

// saveRawServerConfig overwrites a protocol's configuration file through its own
// apply path. A DNS save is a transaction: the request is written, the container
// itself validates it, the container is restarted and the text it serves is read
// back before success is reported. Every other protocol keeps the write-only
// behavior this path has always had.
func (h *Handlers) saveRawServerConfig(
	w http.ResponseWriter,
	r *http.Request,
	client ssh.SSHClient,
	server *models.Server,
	req models.ServerConfigSaveRequest,
) {
	configPath, ok := models.ConfigPathForProtocol(req.Protocol)
	if !ok {
		h.JSONError(w, http.StatusBadRequest, "invalid_protocol", "Unknown protocol")
		return
	}
	if models.NormalizeProtocol(req.Protocol) != rawConfigDNSProtocol {
		if err := client.UploadSudoFile(r.Context(), configPath, []byte(req.Config), rawConfigMode(req.Protocol)); err != nil {
			h.JSONError(w, http.StatusInternalServerError, "save_failed", "Failed to save config")
			return
		}
		h.audit(r, "server.config_save", map[string]any{"server_id": server.ID, "protocol": req.Protocol})
		h.JSONOK(w)
		return
	}
	h.saveRawDNSConfig(w, r, client, server, configPath, req)
}

// saveRawDNSConfig runs the apply-and-verify transaction for one DNS save.
func (h *Handlers) saveRawDNSConfig(
	w http.ResponseWriter,
	r *http.Request,
	client ssh.SSHClient,
	server *models.Server,
	configPath string,
	req models.ServerConfigSaveRequest,
) {
	parent := r.Context()
	budget := newRawConfigBudget(parent)

	// The foreground phase runs under its own deadline: a stalled restart or
	// Docker operation must not outlive the request budget while holding the
	// remote lock, and the caller must get a bounded outcome instead of an
	// abandoned request. Recovery and cleanup derive from WithoutCancel, so they
	// still run once this deadline has passed, and the lock release is bounded by
	// the share reserved for it.
	opCtx, cancel := context.WithTimeout(parent, budget.foreground)
	defer cancel()

	unlock, err := awg.AcquireRemoteServerLockWithReleaseBudget(opCtx, client, serverMutationLockResource(server.ID),
		defaultRawConfigLockHeartbeatInterval, defaultRawConfigLockHeartbeatTimeout, budget.release)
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
	save.budget = budget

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

// defaultRawConfigLockHeartbeatInterval and defaultRawConfigLockHeartbeatTimeout
// mirror the lock helper's defaults: the save holds the same remote lock the
// other lifecycle operations take, with the same heartbeat cadence.
const (
	defaultRawConfigLockHeartbeatInterval = 10 * time.Second
	defaultRawConfigLockHeartbeatTimeout  = 5 * time.Second
)

// newRawConfigSave reads the applied state a save starts from.
func newRawConfigSave(ctx context.Context, client ssh.SSHClient, configPath string, req models.ServerConfigSaveRequest) (*rawConfigSave, error) {
	previous, existed, err := readRawConfigFile(ctx, client, configPath, true)
	if err != nil {
		return nil, err
	}
	return &rawConfigSave{
		ctx:      ctx,
		client:   client,
		protocol: rawConfigDNSProtocol,
		path:     configPath,
		previous: previous,
		existed:  existed,
		text:     []byte(req.Config),
	}, nil
}

// alreadyApplied reports whether a save would change nothing. A saved file that
// matches the request is not proof: an earlier panel wrote this file without
// applying it, a failed apply whose restore also failed leaves it holding text
// the service never read, and a container rebuilt from its image serves its image
// default until the file is copied in again. A repeat is therefore a no-op only
// when a completed, verified save recorded this exact text AND the container
// still holds it.
func (s *rawConfigSave) alreadyApplied() (bool, error) {
	if !s.existed || !bytes.Equal(s.previous, s.text) {
		return false, nil
	}
	recorded, err := s.appliedRecordMatches()
	if err != nil {
		return false, err
	}
	if !recorded {
		return false, nil
	}
	return s.appliedTextMatches()
}

// apply runs the validate/apply/reload/verify transaction. Refusals that need no
// remote write come first, so a rejected save leaves the host exactly as it was,
// including the record of the last verified save. That record is then withdrawn
// before anything live changes and written again only after verification, so
// every interrupted or failed attempt leaves a repeat that applies again.
func (s *rawConfigSave) apply() error {
	if err := s.precheckDNS(); err != nil {
		return err
	}
	if err := s.withdrawAppliedRecord(); err != nil {
		return &rawConfigStepError{rawConfigStepStore, "Failed to prepare the configuration save on the server.", err}
	}
	if err := s.applyDNS(); err != nil {
		return err
	}
	s.recordApplied()
	return nil
}

// rawConfigAppliedSuffix names the record of the last verified save, kept beside
// the configuration file. It holds the SHA-256 of the text that save applied.
const rawConfigAppliedSuffix = ".nexus-applied"

func (s *rawConfigSave) appliedRecordPath() string { return s.path + rawConfigAppliedSuffix }

func (s *rawConfigSave) appliedDigest() string {
	sum := sha256.Sum256(s.text)
	return hex.EncodeToString(sum[:])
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
	switch step {
	case rawConfigStepRollback:
		return "The configuration save was interrupted while restoring the previous configuration, so neither the new nor the old settings could be confirmed. Recovery material was retained; check the server before saving again."
	}
	if action, ok := rawConfigAttempted[step]; ok {
		return "The save stopped while " + action + " and the server did not confirm what happened, so the configuration may or may not be in effect. Recovery material was retained on the server; check it before saving again."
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
