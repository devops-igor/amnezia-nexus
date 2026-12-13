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
)

var (
	// ErrSFTPNotAvailable is returned when SFTP client cannot be opened or is nil.
	ErrSFTPNotAvailable = errors.New("sftp client is not available")
	// ErrEmptyPath is returned when remote path is empty.
	ErrEmptyPath = errors.New("remote path cannot be empty")
)

// sftpRetireBudget bounds the wait for an SFTP round trip whose caller has
// already gone, and the release of whatever that round trip owned. Only an
// abandoned request ever spends it: a live caller is bounded by its own context,
// and a peer that has not answered this long after its caller left is wedged
// rather than slow.
const sftpRetireBudget = 3 * time.Second

// sftpCallResult is one blocking SFTP round trip's outcome.
type sftpCallResult[T any] struct {
	value T
	err   error
}

// awaitSFTPCall runs one blocking SFTP round trip and stops waiting when ctx ends
// first. pkg/sftp exposes no context-aware Stat, Read, Write or Close, so the
// request itself keeps running on the shared client; what this package decides is
// who owns whatever it eventually yields.
//
// An abandoned call is not dropped:
//   - the value it produces is handed to retire, so a subsystem or file handle
//     that arrives after its caller left is released rather than leaked while the
//     pooled transport stays alive;
//   - once the retirement budget expires without an answer, interrupt is called.
//     That is the way out of a request the peer withholds: such a request keeps
//     the subsystem until the channel, or the transport carrying it, is closed.
func awaitSFTPCall[T any](ctx context.Context, call func() (T, error), retire func(T), interrupt func()) (T, error) {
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
		go retireSFTPOutcome(done, retire, interrupt)
		return zero, ctx.Err()
	}
}

// retireSFTPOutcome owns one abandoned call's result. A call the peer answers
// late acquired a resource for nobody, so it is released here; a call the peer
// never answers is interrupted once the retirement budget is spent, which
// releases the request and lets its last step be taken in the same owner instead
// of disappearing with the goroutine.
func retireSFTPOutcome[T any](done <-chan sftpCallResult[T], retire func(T), interrupt func()) {
	timer := time.NewTimer(sftpRetireBudget)
	defer timer.Stop()
	select {
	case result := <-done:
		if retire != nil {
			retire(result.value)
		}
		return
	case <-timer.C:
	}
	if interrupt != nil {
		interrupt()
	}
	settle := time.NewTimer(sftpRetireBudget)
	defer settle.Stop()
	select {
	case result := <-done:
		if retire != nil {
			retire(result.value)
		}
	case <-settle.C:
	}
}

// awaitSFTPError is awaitSFTPCall for a round trip that reports only an error.
func awaitSFTPError(ctx context.Context, call func() error, interrupt func()) error {
	_, err := awaitSFTPCall(ctx, func() (struct{}, error) { return struct{}{}, call() }, nil, interrupt)
	return err
}

// closeSFTPLate releases a resource whose caller has already gone. The wait is
// bounded by the retirement budget and does not consult the context that just
// ended, because asking it for permission is exactly what left the peer holding
// the resource.
func closeSFTPLate(release func() error) {
	released := make(chan struct{})
	go func() {
		_ = release()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(sftpRetireBudget):
		// The subsystem or transport this resource belongs to releases it when
		// its own retirement fence expires.
	}
}

// closeSFTPHandle releases one remote file handle. A caller that is still live
// waits for the close, bounded by its own context; a caller that has already
// gone hands the handle to an owner with its own budget.
func closeSFTPHandle(ctx context.Context, file *sftp.File, interrupt func()) {
	if file == nil {
		return
	}
	if ctx.Err() != nil {
		go closeSFTPLate(file.Close)
		return
	}
	_ = awaitSFTPError(ctx, file.Close, interrupt)
}

// closeLateSFTPFile releases a handle that finished opening after its caller
// left, so the peer is not left holding a file nobody will ever read or write.
func closeLateSFTPFile(file *sftp.File) {
	if file == nil {
		return
	}
	go closeSFTPLate(file.Close)
}

// closeLateSFTPSubsystem releases a subsystem that finished opening after its
// caller left: it was never installed, so nothing else would release it while the
// pooled transport stays alive.
func closeLateSFTPSubsystem(late *sftp.Client) {
	if late == nil {
		return
	}
	go closeSFTPLate(late.Close)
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

// SFTPUpload writes content to remotePath, ensuring parent directory exists and setting file permissions.
func SFTPUpload(ctx context.Context, client *sftp.Client, remotePath string, content []byte, mode os.FileMode) error {
	return uploadOverSFTP(ctx, client, nil, remotePath, content, mode)
}

// uploadOverSFTP is SFTPUpload for a channel with an owning side, so a caller
// that stops waiting neither stays held by the peer's answer nor abandons the
// handle and channel it opened.
func uploadOverSFTP(ctx context.Context, client *sftp.Client, interrupt func(), remotePath string, content []byte, mode os.FileMode) error {
	if client == nil {
		return ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	dir := path.Dir(remotePath)
	if err := awaitSFTPError(ctx, func() error { return EnsureRemoteDir(client, dir, 0755) }, interrupt); err != nil {
		return fmt.Errorf("failed to ensure parent directory %s: %w", dir, err)
	}

	file, err := awaitSFTPCall(ctx,
		func() (*sftp.File, error) { return client.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC) },
		closeLateSFTPFile,
		interrupt)
	if err != nil {
		return fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer closeSFTPHandle(ctx, file, interrupt)

	// Chmod the still-empty file BEFORE writing the payload: the server creates it with its
	// default umask (typically 0644), so a failed chmod must abort before secret bytes reach disk.
	if err := awaitSFTPError(ctx, func() error { return client.Chmod(remotePath, mode) }, interrupt); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", remotePath, err)
	}

	if _, err := awaitSFTPCall(ctx, func() (int, error) { return file.Write(content) }, nil, interrupt); err != nil {
		return fmt.Errorf("failed to write content to %s: %w", remotePath, err)
	}

	return nil
}

// SFTPDownload reads the complete content of a remote file over SFTP.
func SFTPDownload(ctx context.Context, client *sftp.Client, remotePath string) ([]byte, error) {
	return downloadOverSFTP(ctx, client, nil, remotePath)
}

// downloadOverSFTP is SFTPDownload for a channel with an owning side.
func downloadOverSFTP(ctx context.Context, client *sftp.Client, interrupt func(), remotePath string) ([]byte, error) {
	if client == nil {
		return nil, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	file, err := awaitSFTPCall(ctx,
		func() (*sftp.File, error) { return client.Open(remotePath) },
		closeLateSFTPFile,
		interrupt)
	if err != nil {
		return nil, fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer closeSFTPHandle(ctx, file, interrupt)

	data, err := awaitSFTPCall(ctx, func() ([]byte, error) { return io.ReadAll(file) }, nil, interrupt)
	if err != nil {
		return nil, fmt.Errorf("failed to read remote file %s: %w", remotePath, err)
	}

	return data, nil
}

// SFTPFileExists checks if a remote file or directory exists over SFTP.
func SFTPFileExists(ctx context.Context, client *sftp.Client, remotePath string) (bool, error) {
	return pathExistsOverSFTP(ctx, client, nil, remotePath)
}

// pathExistsOverSFTP is SFTPFileExists for a channel with an owning side.
func pathExistsOverSFTP(ctx context.Context, client *sftp.Client, interrupt func(), remotePath string) (bool, error) {
	if client == nil {
		return false, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return false, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	_, err := awaitSFTPCall(ctx, func() (os.FileInfo, error) { return client.Stat(remotePath) }, nil, interrupt)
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
