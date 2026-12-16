package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

var (
	// ErrNotConnected is returned when attempting an operation without an active SSH connection.
	ErrNotConnected = errors.New("not connected to SSH server")
	// ErrCommandTimeout is returned when a command execution exceeds its context deadline.
	ErrCommandTimeout = errors.New("command execution timed out")
	// ErrCommandOutcomeUnknown reports that this package read no usable terminal
	// result for a command the peer may have received, so the remote state is
	// unestablished. It is not a report that the command failed and it is not a
	// license to retry or to compensate: the command may still be running, and
	// only the caller that knows the remote effect can decide what to do.
	ErrCommandOutcomeUnknown = errors.New("remote command outcome unknown")
	// ErrSessionUnavailable reports that the peer refused a new session channel
	// because its per-connection session capacity is currently exhausted. It is
	// a transient capacity refusal, not a lost helper: the connection may still
	// serve later sessions once an earlier one has closed.
	ErrSessionUnavailable = errors.New("ssh session capacity temporarily unavailable")
)

// isSessionCapacityRefusal reports whether the peer explicitly rejected a
// session channel for a capacity or transient channel reason.
func isSessionCapacityRefusal(err error) bool {
	var openErr *gossh.OpenChannelError
	if !errors.As(err, &openErr) {
		return false
	}
	return openErr.Reason == gossh.Prohibited ||
		openErr.Reason == gossh.ResourceShortage ||
		openErr.Reason == gossh.ConnectionFailed
}

// CommandOutcomeUnknown reports whether a failed remote command left its
// terminal result unread. Three shapes produce that: the dispatch phase failed
// after the exec request may have been written, the session ended without the
// peer's exit status, or the caller stopped waiting before any result arrived.
// A command that DID report an exit status is settled even when that status is a
// failure, so a caller can tell an observed failure from an outcome nobody read.
//
// Two levels of answer exist here, and they differ on purpose. Testing the
// returned error against ErrCommandOutcomeUnknown is exact: that marker is only
// present when RunSession knows the request may have reached the peer and no
// terminal result was read. This predicate is the conservative reading for
// composite callers that wrap their own operations: a bare
// context.Canceled/DeadlineExceeded (or this package's timeout error) can also
// mean nothing was dispatched, and from the outside this package cannot tell
// which, so the answer is "unestablished" rather than "certainly nothing ran".
func CommandOutcomeUnknown(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrCommandOutcomeUnknown) {
		return true
	}
	if errors.Is(err, ErrCommandTimeout) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) {
		return true
	}
	var exitMissing *gossh.ExitMissingError
	return errors.As(err, &exitMissing)
}

// EscapeShellArg safely quotes a string for use as a single argument in a POSIX shell command line.
// Null bytes (\x00) are stripped to prevent argument truncation attacks.
func EscapeShellArg(arg string) string {
	sanitized := strings.ReplaceAll(arg, "\x00", "")
	if sanitized == "" {
		return "''"
	}
	// Replace single quotes with '\'', and enclose the whole string in single quotes
	return "'" + strings.ReplaceAll(sanitized, "'", `'\''`) + "'"
}

// CleanSudoCommand removes leading "sudo " prefix and redundant whitespace.
func CleanSudoCommand(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	for strings.HasPrefix(trimmed, "sudo ") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "sudo "))
	}
	return trimmed
}

// FormatSudoCommand prepares the shell command and stdin password for sudo execution.
func FormatSudoCommand(cmd, password string, isRoot bool) (formattedCmd string, stdinInput string) {
	cleanCmd := CleanSudoCommand(cmd)
	if isRoot {
		return cleanCmd, ""
	}

	escapedCmd := EscapeShellArg(cleanCmd)
	if password != "" {
		// Use -S (read password from stdin) and -p '' (no prompt)
		formattedCmd = fmt.Sprintf("sudo -S -p '' -- /bin/bash -c %s", escapedCmd)
		stdinInput = password + "\n"
	} else {
		// Non-root with passwordless sudo
		formattedCmd = fmt.Sprintf("sudo -n -p '' -- /bin/bash -c %s", escapedCmd)
		stdinInput = ""
	}

	return formattedCmd, stdinInput
}

// SafeBuffer is a thread-safe bytes.Buffer.
type SafeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *SafeBuffer) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *SafeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// commandRejected reports whether the peer answered the exec request with an
// explicit refusal. x/crypto/ssh formats that answer as the fixed message
// "ssh: command <cmd> failed" and reports a transport failure as the failure
// itself, so only a refusal proves the command certainly never ran. The message
// shape is pinned by the refusal fixture beside this file; a library change to
// it fails that fixture loudly instead of silently reclassifying a refusal.
func commandRejected(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.HasPrefix(message, "ssh: command ") && strings.HasSuffix(message, " failed")
}

// commandOutcomeUnknownError marks a command whose terminal result was never
// read, keeping the cause for the log without turning it into a reported result.
func commandOutcomeUnknownError(cause error) error {
	return fmt.Errorf("%w: %w", ErrCommandOutcomeUnknown, cause)
}

// abandonedCommandResult is the answer for a command whose caller stopped
// waiting after the request was written: no terminal result was read, so the
// outcome is unknown. A deadline keeps the transport timeout shape the callers
// already recognize, with the unknown marker beside it.
func abandonedCommandResult(ctxErr error) error {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w: %v", ErrCommandOutcomeUnknown, ErrCommandTimeout, ctxErr)
	}
	return commandOutcomeUnknownError(ctxErr)
}

// classifyRunFailure maps the Wait result of a dispatched command to its exit
// status. A reported exit status is settled even when it is a failure; a missing
// or unreadable one means no terminal result was available to the caller and the
// outcome is unknown.
//
// A plain I/O error belongs in the unknown case even when the command may have
// exited zero: the library returns a stdin/stdout/stderr copy error instead of
// the exit status it read, so neither a status nor a definite failure can be
// reported from it.
func classifyRunFailure(runErr error) (int, error) {
	if runErr == nil {
		return 0, nil
	}
	var exitErr *gossh.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	var exitMissing *gossh.ExitMissingError
	if errors.As(runErr, &exitMissing) {
		return -1, commandOutcomeUnknownError(exitMissing)
	}
	return -1, commandOutcomeUnknownError(runErr)
}

// awaitResult reports whether a phase result was read from resCh. A result that
// has already arrived wins over a caller that stopped waiting at the same
// moment: the unknown marker means "no usable result", so returning it for an
// answer this package did read would be a false unknown that hides a settled
// command — or, for the dispatch phase, a definite refusal — from an
// operator-facing answer.
func awaitResult(ctx context.Context, resCh <-chan error) (error, bool) {
	select {
	case res := <-resCh:
		return res, true
	case <-ctx.Done():
		select {
		case res := <-resCh:
			return res, true
		default:
			return nil, false
		}
	}
}

// abandonedSessionRetireGrace bounds how long the terminal cleanup of a
// canceled command waits for the peer to retire the session after asking it
// to stop. A peer that reports the command's terminal result has finished
// with the session; a peer that reports nothing gets the terminal channel
// close forced after this grace.
const abandonedSessionRetireGrace = time.Second

// abandonedSessionCloseGrace bounds the wait for the channel teardown after
// the cleanup forces the terminal close. The canceled command's caller waits
// for the cleanup for at most the sum of both graces.
const abandonedSessionCloseGrace = 500 * time.Millisecond

// retireAbandonedCommand takes over a started session whose caller stopped
// waiting and owns its terminal cleanup. It asks the peer to stop the command
// and waits for the peer to report the command's terminal result, which is
// the peer's acknowledgment that it is done with the session. Only then is
// the session slot returned, so a capacity-limited peer does not see the next
// session while this one is still retiring. A peer that reports nothing gets
// the terminal channel close forced after the retire grace, and the cleanup
// still waits for the channel teardown that close triggers.
func retireAbandonedCommand(session *gossh.Session, wait <-chan error) {
	_ = session.Signal(gossh.SIGKILL)
	retire := time.NewTimer(abandonedSessionRetireGrace)
	defer retire.Stop()
	select {
	case <-wait:
		return
	case <-retire.C:
	}
	_ = session.Close()
	teardown := time.NewTimer(abandonedSessionCloseGrace)
	defer teardown.Stop()
	select {
	case <-wait:
	case <-teardown.C:
	}
}

// retireUnacknowledgedCommand takes over a session whose exec request was
// still being written when the caller gave up. The in-flight Start call
// answers whether a command actually started: a started command gets the same
// terminal retirement as any other abandoned one, while an unstarted session
// only needs its channel closed.
func retireUnacknowledgedCommand(session *gossh.Session, start <-chan error) {
	if startErr, settled := awaitStartOutcome(start, abandonedSessionRetireGrace); settled {
		retireStartedWhenAccepted(session, startErr)
		return
	}
	// The exec write never settled. Close the channel so a peer that accepted
	// it learns the session is over; the start outcome settles once that close
	// is processed.
	_ = session.Close()
	if startErr, settled := awaitStartOutcome(start, abandonedSessionCloseGrace); settled {
		retireStartedWhenAccepted(session, startErr)
	}
}

// awaitStartOutcome waits up to wait for an in-flight Start call to report
// whether the command started.
func awaitStartOutcome(start <-chan error, wait time.Duration) (error, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case startErr := <-start:
		return startErr, true
	case <-timer.C:
		return nil, false
	}
}

// retireStartedWhenAccepted retires a command whose Start outcome is known. A
// rejected or failed start leaves no command to retire, so only the channel is
// closed; an accepted start is retired like any abandoned started command.
func retireStartedWhenAccepted(session *gossh.Session, startErr error) {
	if startErr != nil {
		_ = session.Close()
		return
	}
	wait := make(chan error, 1)
	go func() {
		wait <- session.Wait()
	}()
	retireAbandonedCommand(session, wait)
}

// handOffSession starts the terminal cleanup for a canceled session on its
// own goroutine: the cleanup writes to the SSH transport, and a write to a
// connection that stopped draining blocks. An ungated caller returns without
// waiting, so a caller already at its deadline (for example a remote-lock
// release) does not add the retirement grace to its own latency.
//
// A caller that holds a session-gate slot waits for the cleanup, bounded, so
// the serialized lane it shares with the next session only starts that
// session's budget once the peer has retired this one. The cleanup owns the
// slot in both cases: the release callback it carries returns the token only
// after the peer has retired the session, so capacity is never handed back
// while the peer still counts the session.
func handOffSession(retire func(), gated bool) {
	if !gated {
		go retire()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		retire()
	}()
	timer := time.NewTimer(abandonedSessionRetireGrace + abandonedSessionCloseGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// executeOnSession writes the command to a started session and reads its terminal
// result. It reports whether it abandoned the session, in which case the session
// has been handed to an owner that closes it and the caller must not close it
// again.
//
// The dispatch phase and the terminal phase are tracked apart because they mean
// different things to the caller. A request the peer explicitly refused proves
// the command did not run. A request that may have reached the peer is only
// unknown: the connection can end after the exec request is written and before
// its acknowledgement, and x/crypto/ssh then reports a plain I/O error from Start
// rather than an exit status. Reporting such an attempt as a definite failure
// tells the operator the opposite of what is known and invites a retry beside a
// command that may still be running, so those attempts carry
// ErrCommandOutcomeUnknown.
func executeOnSession(ctx context.Context, session *gossh.Session, cmd string, release func(), gated bool) (int, error, bool) {
	startCh := make(chan error, 1)
	go func() {
		startCh <- session.Start(cmd)
	}()

	startErr, dispatched := awaitResult(ctx, startCh)
	if !dispatched {
		handOffSession(func() {
			defer release()
			retireUnacknowledgedCommand(session, startCh)
		}, gated)
		return -1, abandonedCommandResult(ctx.Err()), true
	}
	if startErr != nil {
		if commandRejected(startErr) {
			return -1, fmt.Errorf("failed to start command: %w", startErr), false
		}
		return -1, commandOutcomeUnknownError(startErr), false
	}

	runCh := make(chan error, 1)
	go func() {
		runCh <- session.Wait()
	}()

	runErr, settled := awaitResult(ctx, runCh)
	if !settled {
		handOffSession(func() {
			defer release()
			retireAbandonedCommand(session, runCh)
		}, gated)
		return -1, abandonedCommandResult(ctx.Err()), true
	}

	code, err := classifyRunFailure(runErr)
	return code, err, false
}

// SessionGate bounds how many session channels one SSH connection may hold at
// once, counting a session until its channel has actually been closed. A
// transient peer capacity refusal is surfaced as ErrSessionUnavailable.
type SessionGate struct {
	tokens chan struct{}
}

// NewSessionGate creates a gate that admits at most limit simultaneous
// sessions. The limit is clamped to at least one.
func NewSessionGate(limit int) *SessionGate {
	if limit < 1 {
		limit = 1
	}
	gate := &SessionGate{tokens: make(chan struct{}, limit)}
	for range limit {
		gate.tokens <- struct{}{}
	}
	return gate
}

// Run executes one command while holding a gate token. The token is returned
// only after the session channel, including an abandoned session's cleanup,
// has been closed, so consecutive sessions never overlap on the transport's
// capacity accounting.
func (g *SessionGate) Run(ctx context.Context, client *gossh.Client, cmd string, stdin io.Reader) (stdout string, stderr string, exitCode int, err error) {
	if g == nil {
		return RunSession(ctx, client, cmd, stdin)
	}
	if client == nil {
		return "", "", -1, ErrNotConnected
	}
	if err := ctx.Err(); err != nil {
		return "", "", -1, err
	}
	select {
	case <-g.tokens:
	case <-ctx.Done():
		return "", "", -1, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		g.tokens <- struct{}{}
		return "", "", -1, err
	}
	return runSession(ctx, client, cmd, stdin, func() { g.tokens <- struct{}{} })
}

// RunSession executes a command on an SSH client with context cancellation, stdin support, and exit code capture.
//
// The command is opened, dispatched and awaited as separate phases, and the
// error that comes back says which of them answered. A session that never opened,
// or a request the peer explicitly refused, is a definite failure. A command
// whose terminal status was read reports that status, including a nonzero one. A
// command that may have been dispatched without ever producing a terminal result
// carries ErrCommandOutcomeUnknown: the remote state is unestablished, and the
// caller must not report it as a definite failure or treat it as a safe automatic
// retry or compensation signal.
func RunSession(ctx context.Context, client *gossh.Client, cmd string, stdin io.Reader) (stdout string, stderr string, exitCode int, err error) {
	return runSession(ctx, client, cmd, stdin, nil)
}

func releaseSlotFunc(release func()) func() {
	if release == nil {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(release)
	}
}

func runSession(ctx context.Context, client *gossh.Client, cmd string, stdin io.Reader, release func()) (stdout string, stderr string, exitCode int, err error) {
	releaseSlot := releaseSlotFunc(release)
	gated := release != nil
	if client == nil {
		releaseSlot()
		return "", "", -1, ErrNotConnected
	}
	if err := ctx.Err(); err != nil {
		releaseSlot()
		return "", "", -1, err
	}
	session, err := openSession(ctx, client, releaseSlot)
	if err != nil {
		return "", "", -1, err
	}
	return runOpenedSession(ctx, session, cmd, stdin, releaseSlot, gated)
}

func openSession(ctx context.Context, client *gossh.Client, release func()) (*gossh.Session, error) {
	// The open phase is tracked apart too: NewSession writes to the SSH transport,
	// which blocks while the connection stops draining, so it runs in its own
	// goroutine. When the caller stops waiting first, the late session is handed
	// to an owner that closes it instead of being dropped. The gate token is
	// returned by that owner only after the session has been closed.
	type sessionResult struct {
		session *gossh.Session
		err     error
	}
	sessCh := make(chan sessionResult, 1)
	go func() {
		s, err := client.NewSession()
		sessCh <- sessionResult{session: s, err: err}
	}()

	select {
	case <-ctx.Done():
		// The session was never started, so it has no command whose terminal
		// result could be awaited: closing its channel is the last client
		// step, and the handler releases the slot after that write.
		go func() {
			defer release()
			res := <-sessCh
			if res.session != nil {
				_ = res.session.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-sessCh:
		if res.err != nil {
			release()
			if isSessionCapacityRefusal(res.err) {
				return nil, fmt.Errorf("%w: %w", ErrSessionUnavailable, res.err)
			}
			return nil, fmt.Errorf("failed to open SSH session: %w", res.err)
		}
		return res.session, nil
	}
}

func runOpenedSession(ctx context.Context, session *gossh.Session, cmd string, stdin io.Reader, release func(), gated bool) (stdout string, stderr string, exitCode int, err error) {
	// The session is closed here instead of from a deferred call so the
	// cancellation path can hand it to a background owner without closing it
	// twice. The gate token is released after that close in either path.
	abandoned := false
	defer func() {
		if !abandoned {
			_ = session.Close()
			release()
		}
	}()

	var stdoutBuf SafeBuffer
	var stderrBuf SafeBuffer

	session.Stdout = &stdoutBuf
	session.Stderr = &stderrBuf

	if stdin != nil {
		val := reflect.ValueOf(stdin)
		if val.Kind() != reflect.Ptr || !val.IsNil() {
			session.Stdin = stdin
		}
	}

	exitCode, err, abandoned = executeOnSession(ctx, session, cmd, release, gated)
	return strings.TrimSpace(stdoutBuf.String()), strings.TrimSpace(stderrBuf.String()), exitCode, err
}
