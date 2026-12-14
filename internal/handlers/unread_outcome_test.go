package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The two mutating sites that dispatch over SSH, and the answers an operator must
// be able to tell apart. exec_ack_loss_test.go pins which transport shapes carry
// ssh.ErrCommandOutcomeUnknown, and client_unread_outcome_test.go pins that the
// two Client methods these handlers call keep that marker through their own
// wrapping; these cases prove the handlers read it.
const (
	remoteRefusalText = "failed to start command: ssh: command 'true' failed"
	observedExitCode  = 7
)

// unreadOutcomeHost is the handler fixture for both sites: it answers the reboot
// command and the raw configuration upload from the test, so every transport
// answer of exec_ack_loss_test.go can be replayed through the real handler.
type unreadOutcomeHost struct {
	*testMockSSHClient
	mu         sync.Mutex
	rebootCode int
	rebootErr  error
	uploadErr  error
	reboots    int
	uploads    int
}

func (h *unreadOutcomeHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, "nohup reboot ") {
		h.mu.Lock()
		h.reboots++
		h.mu.Unlock()
		return "", "", h.rebootCode, h.rebootErr
	}
	return h.testMockSSHClient.RunSudoCommand(ctx, cmd)
}

func (h *unreadOutcomeHost) UploadSudoFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	h.mu.Lock()
	h.uploads++
	h.mu.Unlock()
	if h.uploadErr != nil {
		return h.uploadErr
	}
	return h.testMockSSHClient.UploadSudoFile(ctx, remotePath, content, mode)
}

func (h *unreadOutcomeHost) counts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reboots, h.uploads
}

// newUnreadOutcomeHandlers builds a handler set whose pool, xray manager and
// config managers all share the recording host, so the real command path runs.
func newUnreadOutcomeHandlers(t *testing.T) (*Handlers, *models.Server, *unreadOutcomeHost, http.Handler) {
	t.Helper()
	mock := &testMockSSHClient{}
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)
	host := &unreadOutcomeHost{testMockSSHClient: mock}
	pool := &capabilityBoundaryPool{client: host}
	h.sshPool = pool
	h.xrayMgr = xray.NewXrayManager(pool)
	enableRawConfigManagers(h)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "unread-outcome-server",
		Host:      "192.0.2.80",
		SSHUser:   "root",
		Protocols: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	server, err := db.GetServer(context.Background(), serverID)
	if err != nil || server == nil {
		t.Fatalf("GetServer: %v", err)
	}
	return h, server, host, setupFullServerRouter(h)
}

// captureRemoteAudit is the package audit capture, named here for what these
// cases read it for: what the record says about a mutating operation's outcome.
func captureRemoteAudit(t *testing.T) *auditCapture {
	t.Helper()
	return captureAudit(t)
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response body is not JSON (%v): %s", err, rec.Body.String())
	}
	return body
}

// assertUnknownAnswer checks the response says unknown — not failed — and names
// the site it belongs to.
func assertUnknownAnswer(t *testing.T, rec *httptest.ResponseRecorder, wantCode string, wantDetail string) {
	t.Helper()
	if rec.Code != http.StatusAccepted {
		t.Fatalf("unread outcome answered %d %s, want 202", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["status"] != "unknown" {
		t.Fatalf("response status = %v, want the explicit unknown", body["status"])
	}
	if body["code"] != wantCode {
		t.Fatalf("response code = %v, want %q", body["code"], wantCode)
	}
	if body["message"] != wantDetail {
		t.Fatalf("response message = %v, want the fixed detail %q", body["message"], wantDetail)
	}
	// The failure shape must be absent, not merely accompanied by the new one.
	if _, present := body["error"]; present {
		t.Fatalf("unread outcome also carries a failure error field: %v", body)
	}
	if strings.Contains(rec.Body.String(), "operation_failed") || strings.Contains(rec.Body.String(), "save_failed") {
		t.Fatalf("unread outcome reports a failure code: %s", rec.Body.String())
	}
}

// assertFailedAnswer checks an observed failure keeps the answer it always had.
func assertFailedAnswer(t *testing.T, rec *httptest.ResponseRecorder, wantCode string) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("observed failure answered %d %s, want 500", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["error"] != wantCode {
		t.Fatalf("observed failure code = %v, want %q", body["error"], wantCode)
	}
	if body["status"] == "unknown" {
		t.Fatalf("observed failure is reported as unknown: %v", body)
	}
}

// eventsNamed returns the audit records for one event name.
func eventsNamed(capture *auditCapture, event string) []map[string]any {
	var out []map[string]any
	for _, rec := range capture.all() {
		if name, _ := rec["event"].(string); name == event {
			out = append(out, rec)
		}
	}
	return out
}

// assertAuditSaysUnknown checks an unread outcome is recorded as unknown.
func assertAuditSaysUnknown(t *testing.T, capture *auditCapture, event string) {
	t.Helper()
	records := eventsNamed(capture, event)
	if len(records) == 0 {
		t.Fatalf("an unread outcome wrote no %s record: %v", event, capture.all())
	}
	for _, rec := range records {
		if rec[remoteOutcomeUnknownAuditKey] == remoteOutcomeUnknownAuditValue {
			return
		}
	}
	t.Fatalf("no %s record says %s=%s: %v", event, remoteOutcomeUnknownAuditKey, remoteOutcomeUnknownAuditValue, records)
}

// assertNoAuditEvent checks an observed failure is not recorded as a mutating
// event at all, so nothing in the record reads as unknown or as applied.
func assertNoAuditEvent(t *testing.T, capture *auditCapture, event string) {
	t.Helper()
	if records := eventsNamed(capture, event); len(records) != 0 {
		t.Fatalf("an observed failure was recorded as a %s event: %v", event, records)
	}
}

// assertAuditWithoutOutcome checks a settled success keeps the record it always
// wrote: the event, and no outcome field claiming anything about an unread result.
func assertAuditWithoutOutcome(t *testing.T, capture *auditCapture, event string) {
	t.Helper()
	records := eventsNamed(capture, event)
	if len(records) != 1 {
		t.Fatalf("%s records = %d, want exactly one: %v", event, len(records), capture.all())
	}
	if value, present := records[0][remoteOutcomeUnknownAuditKey]; present {
		t.Fatalf("an acknowledged success carries %s=%v: %v", remoteOutcomeUnknownAuditKey, value, records[0])
	}
}

// TestRebootUnreadOutcomeIsUnknown is the reboot acceptance proof: a lost
// acknowledgement is reported as unknown, and the attempt is recorded as unknown
// rather than as a failed or applied reboot.
func TestRebootUnreadOutcomeIsUnknown(t *testing.T) {
	_, server, host, router := newUnreadOutcomeHandlers(t)
	capture := captureRemoteAudit(t)
	host.rebootErr = fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, io.ErrUnexpectedEOF)
	host.rebootCode = -1

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reboot", server.ID), nil))

	if reboots, _ := host.counts(); reboots != 1 {
		t.Fatalf("reboot dispatched %d times, want 1: a case that never sent the command proves nothing", reboots)
	}
	assertUnknownAnswer(t, rec, rebootOutcomeUnknownCode, rebootOutcomeUnknownDetail)
	assertAuditSaysUnknown(t, capture, "server.reboot")
}

// TestRebootObservedAnswersStayFailures pairs the case above: an explicit
// refusal, a nonzero exit and a caller cancellation before dispatch are failures
// and are not recorded as unknown. The cancellation arm is the control for the
// exact-marker decision: the conservative ssh.CommandOutcomeUnknown also answers
// true for a bare context error, and a command that was never dispatched must not
// be reported as possibly applied.
func TestRebootObservedAnswersStayFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		err  error
	}{
		{name: "explicit refusal", code: -1, err: errors.New(remoteRefusalText)},
		{name: "nonzero exit", code: observedExitCode},
		{name: "cancel before dispatch", code: -1, err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, server, host, router := newUnreadOutcomeHandlers(t)
			capture := captureRemoteAudit(t)
			host.rebootCode, host.rebootErr = tc.code, tc.err

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reboot", server.ID), nil))

			if reboots, _ := host.counts(); reboots != 1 {
				t.Fatalf("reboot dispatched %d times, want 1", reboots)
			}
			assertFailedAnswer(t, rec, "operation_failed")
			assertNoAuditEvent(t, capture, "server.reboot")
		})
	}
}

// TestRebootSuccessIsUnchanged is the positive control: an acknowledged reboot is
// still 200 {"status":"ok"} and is still recorded as the same event.
func TestRebootSuccessIsUnchanged(t *testing.T) {
	_, server, _, router := newUnreadOutcomeHandlers(t)
	capture := captureRemoteAudit(t)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reboot", server.ID), nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("acknowledged reboot = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if body := decodeBody(t, rec); body["status"] != "ok" {
		t.Fatalf("acknowledged reboot status = %v, want ok", body["status"])
	}
	assertAuditWithoutOutcome(t, capture, "server.reboot")
}

// TestRawConfigSaveUnreadOutcomeIsUnknown is the raw-save acceptance proof: a
// write whose acknowledgement was lost at the move into place is reported as
// unknown, and recorded as unknown rather than as a failed or completed save. The
// error is the shape client_unread_outcome_test.go records from the real uploader
// for that step.
func TestRawConfigSaveUnreadOutcomeIsUnknown(t *testing.T) {
	_, server, host, router := newUnreadOutcomeHandlers(t)
	capture := captureRemoteAudit(t)
	host.uploadErr = replaceOutcomeUnknownError("/opt/mtproxyl/settings.conf")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, rawSaveRequest(t, server.ID))

	if _, uploads := host.counts(); uploads != 1 {
		t.Fatalf("config write attempted %d times, want 1: a case that never wrote proves nothing", uploads)
	}
	assertUnknownAnswer(t, rec, configSaveOutcomeUnknownCode, configSaveOutcomeUnknownDetail)
	assertAuditSaysUnknown(t, capture, "server.config_save")
}

// TestRawConfigSaveStagingLossStaysFailure is the boundary regression: the upload
// runs several privileged steps before it can touch the destination, and a lost
// reply at any of them proves the file was not replaced. Reporting those as unknown
// would tell an operator that settings which never left the panel may be live, so
// each stays the save failure it always was and no save outcome is recorded.
//
// The error shapes are the ones client_unread_outcome_test.go observes from the
// real uploader for these steps: the transport's unknown marker with no
// replacement marker, and the step named in the wrapper.
func TestRawConfigSaveStagingLossStaysFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{
			name: "staging directory",
			err:  uploadStepUnknownError("failed to create secure staging directory /tmp/_stage_1 (code -1)", nil),
		},
		{
			name: "staging file",
			err:  uploadStepUnknownError("failed to pre-create secure staging file /tmp/_stage_1/payload (code -1)", nil),
		},
		{
			name: "destination directory",
			err:  uploadStepUnknownError("failed to create target directory /opt/mtproxyl (code -1)", nil),
		},
		{
			name: "staging transfer",
			err:  uploadStepUnknownError("failed to upload temporary file", io.ErrUnexpectedEOF),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, server, host, router := newUnreadOutcomeHandlers(t)
			capture := captureRemoteAudit(t)
			host.uploadErr = tc.err

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, rawSaveRequest(t, server.ID))

			if _, uploads := host.counts(); uploads != 1 {
				t.Fatalf("config write attempted %d times, want 1", uploads)
			}
			assertFailedAnswer(t, rec, "save_failed")
			assertNoAuditEvent(t, capture, "server.config_save")
		})
	}
}

// replaceOutcomeUnknownError is the error the uploader returns when the move into
// place lost its reply: the replacement marker, the step that was in flight and the
// transport's unknown marker, in that order.
func replaceOutcomeUnknownError(remotePath string) error {
	return fmt.Errorf("%w: %w", ssh.ErrReplaceOutcomeUnknown,
		fmt.Errorf("failed to move file to %s (code -1, err: ): %w", remotePath,
			fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, io.ErrUnexpectedEOF)))
}

// uploadStepUnknownError is the error the uploader returns when a step before the
// move lost its reply: the transport's unknown marker and the step, with no
// replacement marker, because the destination was not touched.
func uploadStepUnknownError(step string, cause error) error {
	if cause == nil {
		cause = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%s: %w", step, fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, cause))
}

// TestRawConfigSaveObservedAnswersStayFailures pairs it: a refusal, a nonzero
// exit and a bare cancellation before dispatch still report save_failed and are
// not recorded as unknown.
func TestRawConfigSaveObservedAnswersStayFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "explicit refusal", err: errors.New(remoteRefusalText)},
		{name: "nonzero exit", err: errors.New("failed to chmod file /opt/mtproxyl/settings.conf (code 7, err: )")},
		{name: "cancel before dispatch", err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, server, host, router := newUnreadOutcomeHandlers(t)
			capture := captureRemoteAudit(t)
			host.uploadErr = tc.err

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, rawSaveRequest(t, server.ID))

			if _, uploads := host.counts(); uploads != 1 {
				t.Fatalf("config write attempted %d times, want 1", uploads)
			}
			assertFailedAnswer(t, rec, "save_failed")
			assertNoAuditEvent(t, capture, "server.config_save")
		})
	}
}

// TestRawConfigSaveSuccessIsUnchanged is the positive control for the save site:
// an acknowledged write is still 200 {"status":"ok"} and the stored bytes are the
// submitted ones. A telemt save now carries the post-save verification outcome,
// so the unchanged raw-save answer is exercised with a protocol whose raw save
// has no applied-state verification.
func TestRawConfigSaveSuccessIsUnchanged(t *testing.T) {
	h, server, host, router := newUnreadOutcomeHandlers(t)
	// An unavailable xray manager routes the vless save through the raw-save
	// path, whose answer is the one this control pins.
	h.xrayMgr = nil
	capture := captureRemoteAudit(t)
	config := testXrayConfig

	rec := performServerConfigSave(t, router, server.ID, models.ProtocolVLESS, config)

	if rec.Code != http.StatusOK {
		t.Fatalf("acknowledged save = %d %s, want 200", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["status"] != "ok" {
		t.Fatalf("acknowledged save status = %v, want ok", body["status"])
	}
	if _, present := body["outcome"]; present {
		t.Fatalf("non-telemt raw save gained an applied-state outcome: %s", rec.Body.String())
	}
	path, ok := models.ConfigPathForProtocol(models.ProtocolVLESS)
	if !ok {
		t.Fatal("vless has no configuration path")
	}
	if written := host.uploadedFiles[path]; !bytes.Equal(written, []byte(config)) {
		t.Fatalf("acknowledged save stored %q, want the submitted bytes", written)
	}
	assertAuditWithoutOutcome(t, capture, "server.config_save")
}

// rawSaveFixture is a telemt settings document the service's own loader applies
// as written: recognized keys, recognized values, no inline comments, no
// duplicates, and a terminating newline. The raw save path stores it verbatim,
// so the outcome cases stay about the transport answer rather than about text
// the save path might refuse before reaching it.
const rawSaveFixture = "PROXY_MODE='mtproto'\nPROXY_PORT='443'\n"

// rawSaveRequest posts a telemt settings document to the raw save path, which is
// the site that uploads the file without parsing it.
func rawSaveRequest(t *testing.T, serverID int64, config ...string) *http.Request {
	t.Helper()
	document := rawSaveFixture
	if len(config) > 0 {
		document = config[0]
	}
	body, err := json.Marshal(models.ServerConfigSaveRequest{Protocol: "telemt", Config: document})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config/save", serverID), bytes.NewReader(body))
}
