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

	gossh "golang.org/x/crypto/ssh"
)

var (
	// ErrNotConnected is returned when attempting an operation without an active SSH connection.
	ErrNotConnected = errors.New("not connected to SSH server")
	// ErrCommandTimeout is returned when a command execution exceeds its context deadline.
	ErrCommandTimeout = errors.New("command execution timed out")
	// ErrCommandOutcomeUnknown reports that a command was dispatched, or may have
	// been dispatched, and its terminal status was never read. A caller that sees
	// this must not report the request as a definite failure: the command may
	// still be running on the server.
	ErrCommandOutcomeUnknown = errors.New("remote command outcome unknown")
)

// CommandOutcomeUnknown reports whether a failed remote command left the remote
// state unestablished. Two shapes produce that: the caller stopped waiting
// (context deadline, cancellation, or the transport timeout this package reports
// for it), or the session ended without the peer's terminal exit status. A
// command that DID report an exit status is settled even when that status is a
// failure, so a caller can tell an observed failure from an outcome nobody read.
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
// explicit refusal. x/crypto/ssh reports that answer as this fixed error and
// reports a transport failure as the failure itself, so only a refusal proves
// the command certainly never ran.
func commandRejected(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.HasPrefix(message, "ssh: command ") && strings.HasSuffix(message, " failed")
}

// commandOutcomeUnknownError marks a command whose terminal status was never
// read, keeping the cause for the log without turning it into a reported result.
func commandOutcomeUnknownError(cause error) error {
	return fmt.Errorf("%w: %w", ErrCommandOutcomeUnknown, cause)
}

// abandonedCommandResult is the answer for a command whose caller stopped
// waiting after the request was written: the command may still be running, so
// only the outcome is unknown. A deadline keeps the transport timeout shape the
// callers already recognize, with the unknown marker beside it.
func abandonedCommandResult(ctxErr error) error {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w: %v", ErrCommandOutcomeUnknown, ErrCommandTimeout, ctxErr)
	}
	return commandOutcomeUnknownError(ctxErr)
}

// classifyRunFailure maps the Wait result of a dispatched command to its exit
// status. A reported exit status is settled even when it is a failure; a missing
// or broken one means no terminal status was read and the outcome is unknown.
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

// closeAbandonedSession releases a session whose caller has gone. The signal and
// the close both write to the SSH transport, and a write to a connection that
// stopped draining blocks, so they run here rather than in the caller's path.
func closeAbandonedSession(session *gossh.Session) {
	_ = session.Signal(gossh.SIGKILL)
	_ = session.Close()
}

// RunSession executes a command on an SSH client with context cancellation, stdin support, and exit code capture.
//
// The dispatch phase and the terminal phase are tracked apart because they mean
// different things to the caller. A session that never opened, or a request the
// peer explicitly refused, proves the command did not run. A request that may
// have reached the peer is only unknown: the connection can end after the exec
// request is written and before its acknowledgement, and x/crypto/ssh then
// reports a plain I/O error from Start rather than an exit status. Reporting
// such an attempt as a definite failure tells the operator the opposite of what
// is known and invites a retry beside a command that may still be running, so
// those attempts carry ErrCommandOutcomeUnknown.
func RunSession(ctx context.Context, client *gossh.Client, cmd string, stdin io.Reader) (stdout string, stderr string, exitCode int, err error) {
	if client == nil {
		return "", "", -1, ErrNotConnected
	}

	if err := ctx.Err(); err != nil {
		return "", "", -1, err
	}

	// The open phase is tracked apart too: NewSession writes to the SSH transport,
	// which blocks while the connection stops draining, so it runs in its own
	// goroutine. When the caller stops waiting first, the late session is handed
	// to an owner that closes it instead of being dropped.
	type sessionResult struct {
		session *gossh.Session
		err     error
	}
	sessCh := make(chan sessionResult, 1)
	go func() {
		s, err := client.NewSession()
		sessCh <- sessionResult{session: s, err: err}
	}()

	var session *gossh.Session
	select {
	case <-ctx.Done():
		go func() {
			res := <-sessCh
			if res.session != nil {
				_ = res.session.Close()
			}
		}()
		return "", "", -1, ctx.Err()
	case res := <-sessCh:
		if res.err != nil {
			return "", "", -1, fmt.Errorf("failed to open SSH session: %w", res.err)
		}
		session = res.session
	}
	// The session is closed here instead of from a deferred call so the
	// cancellation path can hand it to a background goroutine without closing it
	// twice.
	abandoned := false
	defer func() {
		if !abandoned {
			_ = session.Close()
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

	// Dispatch is its own phase: what fails before the request is written is
	// settled, what fails after it is not.
	startCh := make(chan error, 1)
	go func() {
		startCh <- session.Start(cmd)
	}()

	var startErr error
	select {
	case <-ctx.Done():
		abandoned = true
		go closeAbandonedSession(session)
		return strings.TrimSpace(stdoutBuf.String()), strings.TrimSpace(stderrBuf.String()), -1, abandonedCommandResult(ctx.Err())
	case startErr = <-startCh:
	}

	outStr := strings.TrimSpace(stdoutBuf.String())
	errStr := strings.TrimSpace(stderrBuf.String())

	if startErr != nil {
		if commandRejected(startErr) {
			return outStr, errStr, -1, fmt.Errorf("failed to start command: %w", startErr)
		}
		// The request may have been written before the transport failed, so the
		// command may be running even though nothing was read back.
		return outStr, errStr, -1, commandOutcomeUnknownError(startErr)
	}

	runCh := make(chan error, 1)
	go func() {
		runCh <- session.Wait()
	}()

	var runErr error
	select {
	case <-ctx.Done():
		abandoned = true
		go closeAbandonedSession(session)
	case runErr = <-runCh:
	}

	outStr = strings.TrimSpace(stdoutBuf.String())
	errStr = strings.TrimSpace(stderrBuf.String())

	// Check if context was canceled during execution
	if ctxErr := ctx.Err(); ctxErr != nil {
		return outStr, errStr, -1, abandonedCommandResult(ctxErr)
	}

	code, err := classifyRunFailure(runErr)
	return outStr, errStr, code, err
}
