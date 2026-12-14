package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

var (
	// ErrSFTPNotAvailable is returned when SFTP client cannot be opened or is nil.
	ErrSFTPNotAvailable = errors.New("sftp client is not available")
	// ErrEmptyPath is returned when remote path is empty.
	ErrEmptyPath = errors.New("remote path cannot be empty")
)

// sftpTeardownBudget bounds how long a live operation waits for its own channel
// to finish closing after its transfer is over. Only a peer that withholds its
// channel-close answer ever spends it.
const sftpTeardownBudget = 3 * time.Second

// sftpChannel is one SFTP subsystem, opened for exactly one operation and closed
// with it. Nothing is shared, so no other operation's request, result or
// cancellation is reachable from this channel: a stall ends here, and what the
// peer still holds of it is unknown rather than reclaimed.
type sftpChannel struct {
	session *gossh.Session
	client  *sftp.Client
}

// openSFTPChannel opens one SFTP subsystem on transport for the operation that
// will use it. The transport stays shared with commands and with other
// operations' channels; only the channel opened here belongs to this operation.
//
// A caller that leaves while the subsystem request is still outstanding closes
// the channel it has already opened, so the request is released instead of
// staying with the connection. What the peer does with the channel afterwards is
// unknown here, and nothing outside this channel observes it.
func openSFTPChannel(ctx context.Context, transport *gossh.Client) (*sftpChannel, error) {
	session, err := transport.NewSession()
	if err != nil {
		return nil, err
	}
	released := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-released:
		}
	}()
	client, err := startSFTP(session)
	close(released)
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	return &sftpChannel{session: session, client: client}, nil
}

// startSFTP requests the sftp subsystem on one session channel and returns the
// library client that speaks over it. The peer's stderr is drained because it is
// extended channel data: unread, it would fill the channel window and stall the
// subsystem itself.
func startSFTP(session *gossh.Session) (*sftp.Client, error) {
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if stderr, err := session.StderrPipe(); err == nil {
		go func() { _, _ = io.Copy(io.Discard, stderr) }()
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		return nil, err
	}
	return sftp.NewClientPipe(stdout, stdin)
}

// close releases this operation's channel. Closing it ends every request and
// file handle the operation left on it and reaches nothing that another
// operation owns.
//
// The release is bounded from BEFORE the first step, because the first step is
// a write on the shared transport: the session close send holds the channel's
// write mutex and flushes to the socket, so a stalled or backpressured peer
// stalls it exactly like a data write. Both steps therefore run in one cleanup
// goroutine that this function does not join, and the caller waits for it under
// sftpTeardownBudget and under its own cancellation. The ordering cannot
// deadlock: the caller waits holding no lock, and the cleanup goroutine takes
// only the transport's and the library's own locks and never waits for the
// caller, so no cycle can form; it stays the owner of the channel until it
// finishes, which is why a caller that returns still releases what it opened.
//
// What a peer that withholds the answer still holds is unknown, and this
// package never reports a release it did not observe.
func (ch *sftpChannel) close(ctx context.Context) {
	if ch == nil {
		return
	}
	released := make(chan struct{})
	go func() {
		defer close(released)
		_ = ch.session.Close()
		_ = ch.client.Close()
	}()
	timer := time.NewTimer(sftpTeardownBudget)
	defer timer.Stop()
	select {
	case <-released:
	case <-timer.C:
	case <-ctx.Done():
	}
}

// sftpCallResult is one blocking SFTP round trip's outcome.
type sftpCallResult[T any] struct {
	value T
	err   error
}

// awaitSFTP runs one blocking SFTP step and stops waiting when ctx ends first.
// pkg/sftp has no context-aware Stat, Read, Write or Close, so the request keeps
// running on this operation's own channel; closing that channel releases it, and
// the operation reports the outcome it could not observe as unknown instead of
// waiting for an answer the peer may never send.
func awaitSFTP[T any](ctx context.Context, call func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	done := make(chan sftpCallResult[T], 1)
	go func() {
		value, err := call()
		done <- sftpCallResult[T]{value: value, err: err}
	}()
	select {
	case result := <-done:
		return result.value, result.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

// awaitSFTPError is awaitSFTP for a round trip that reports only an error.
func awaitSFTPError(ctx context.Context, call func() error) error {
	_, err := awaitSFTP(ctx, func() (struct{}, error) { return struct{}{}, call() })
	return err
}

// closeSFTPFile releases one remote file handle inside the operation's budget. A
// release the peer does not answer is reported, because the transfer's own
// result cannot stand as settled when the release behind it was never confirmed.
func closeSFTPFile(ctx context.Context, file *sftp.File) error {
	if file == nil {
		return nil
	}
	_, err := awaitSFTP(ctx, func() (struct{}, error) { return struct{}{}, file.Close() })
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// sftpPathAbsent reports whether a stat failure means the path is absent rather
// than unreachable. os.IsNotExist covers the mapping the dependency makes of
// SSH_FX_NO_SUCH_FILE; the text check covers the servers that answer with a
// status message instead.
func sftpPathAbsent(err error) bool {
	if err == nil {
		return false
	}
	if os.IsNotExist(err) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "not exist") || strings.Contains(message, "file does not exist")
}

// NormalizeLineEndings replaces CRLF with LF in byte slices.
func NormalizeLineEndings(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// EnsureRemoteDir recursively creates remote directories over SFTP similar to mkdir -p.
func EnsureRemoteDir(client *sftp.Client, remoteDir string, mode os.FileMode) error {
	if client == nil {
		return ErrSFTPNotAvailable
	}
	cleanDir := path.Clean(remoteDir)
	if cleanDir == "." || cleanDir == "/" || cleanDir == "" {
		return nil
	}

	// Check if already exists
	fi, err := client.Stat(cleanDir)
	if err == nil {
		if fi.IsDir() {
			return nil
		}
		return fmt.Errorf("remote path %s exists but is not a directory", cleanDir)
	}

	// Recursively ensure parent
	parent := path.Dir(cleanDir)
	if parent != cleanDir && parent != "." && parent != "/" {
		if err := EnsureRemoteDir(client, parent, mode); err != nil {
			return err
		}
	}

	if err := client.Mkdir(cleanDir); err != nil {
		// Ignore error if directory was created concurrently
		if stat, statErr := client.Stat(cleanDir); statErr == nil && stat.IsDir() {
			return nil
		}
		return fmt.Errorf("failed to create remote directory %s: %w", cleanDir, err)
	}

	_ = client.Chmod(cleanDir, mode)
	return nil
}

// validateSFTPTarget refuses the calls every SFTP helper must refuse the same
// way, so the three entry points cannot drift on which of them reports an
// unavailable client or an empty path.
func validateSFTPTarget(client *sftp.Client, remotePath string) error {
	if client == nil {
		return ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return ErrEmptyPath
	}
	return nil
}

// SFTPUpload writes content to remotePath, ensuring parent directory exists and setting file permissions.
func SFTPUpload(ctx context.Context, client *sftp.Client, remotePath string, content []byte, mode os.FileMode) (err error) {
	if err := validateSFTPTarget(client, remotePath); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	dir := path.Dir(remotePath)
	if err := awaitSFTPError(ctx, func() error { return EnsureRemoteDir(client, dir, 0755) }); err != nil {
		return fmt.Errorf("failed to ensure parent directory %s: %w", dir, err)
	}

	file, err := awaitSFTP(ctx,
		func() (*sftp.File, error) { return client.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC) })
	if err != nil {
		return fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	// The handle is released before the caller's channel is torn down, so a
	// reported success is a settled write. A close the peer never answers is
	// reported as the failure it is instead of being swallowed by the transfer's
	// own result.
	defer func() {
		if closeErr := closeSFTPFile(ctx, file); closeErr != nil && err == nil {
			err = fmt.Errorf("failed to close %s: %w", remotePath, closeErr)
		}
	}()

	// Chmod the still-empty file BEFORE writing the payload: the server creates it with its
	// default umask (typically 0644), so a failed chmod must abort before secret bytes reach disk.
	if err := awaitSFTPError(ctx, func() error { return client.Chmod(remotePath, mode) }); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", remotePath, err)
	}

	if _, err := awaitSFTP(ctx, func() (int, error) { return file.Write(content) }); err != nil {
		return fmt.Errorf("failed to write content to %s: %w", remotePath, err)
	}

	return nil
}

// SFTPDownload reads the complete content of a remote file over SFTP.
func SFTPDownload(ctx context.Context, client *sftp.Client, remotePath string) (data []byte, err error) {
	if err := validateSFTPTarget(client, remotePath); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	file, err := awaitSFTP(ctx, func() (*sftp.File, error) { return client.Open(remotePath) })
	if err != nil {
		return nil, fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer func() {
		if closeErr := closeSFTPFile(ctx, file); closeErr != nil && err == nil {
			err = fmt.Errorf("failed to close %s: %w", remotePath, closeErr)
		}
	}()

	data, err = awaitSFTP(ctx, func() ([]byte, error) { return io.ReadAll(file) })
	if err != nil {
		return nil, fmt.Errorf("failed to read remote file %s: %w", remotePath, err)
	}

	return data, nil
}

// SFTPFileExists checks if a remote file or directory exists over SFTP.
func SFTPFileExists(ctx context.Context, client *sftp.Client, remotePath string) (bool, error) {
	if err := validateSFTPTarget(client, remotePath); err != nil {
		return false, err
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	_, err := awaitSFTP(ctx, func() (os.FileInfo, error) { return client.Stat(remotePath) })
	if err == nil {
		return true, nil
	}

	if sftpPathAbsent(err) {
		return false, nil
	}

	return false, err
}

// GenerateRandomTempPath creates a randomized temp file path under /tmp.
func GenerateRandomTempPath(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	if prefix == "" {
		prefix = "amnz"
	}
	return fmt.Sprintf("/tmp/_%s_%s", prefix, hex.EncodeToString(b))
}
