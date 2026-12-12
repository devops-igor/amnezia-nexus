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
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
)

var (
	// ErrSFTPNotAvailable is returned when SFTP client cannot be opened or is nil.
	ErrSFTPNotAvailable = errors.New("sftp client is not available")
	// ErrEmptyPath is returned when remote path is empty.
	ErrEmptyPath = errors.New("remote path cannot be empty")
)

// NormalizeLineEndings replaces CRLF with LF in byte slices.
func NormalizeLineEndings(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// remoteOutcome is the result of one blocking transport call.
type remoteOutcome[T any] struct {
	value T
	err   error
}

// remoteRetireBudgetDefault bounds the wait for an abandoned transport call
// before the subsystem or connection that owns it is closed, and the close a
// retiring owner performs afterwards. Only a resource whose caller has already
// gone ever spends it.
const remoteRetireBudgetDefault = 10 * time.Second

// remoteRetireBudgetNanos holds the active retirement budget in nanoseconds.
// It is atomic because the reads happen on goroutines whose caller is already
// gone, and a test that shortens the budget for a stalled fixture must not race
// with them; zero means the default.
var remoteRetireBudgetNanos atomic.Int64

// remoteRetireBudget returns the active retirement budget.
func remoteRetireBudget() time.Duration {
	if nanos := remoteRetireBudgetNanos.Load(); nanos > 0 {
		return time.Duration(nanos)
	}
	return remoteRetireBudgetDefault
}

// awaitRemote runs one blocking transport call and stops waiting when the
// caller's context ends first. pkg/sftp exposes no context-aware Stat, Chmod,
// Write or Close, so the request itself keeps running on the shared client; what
// changes is that the caller is not held past its own deadline.
func awaitRemote[T any](ctx context.Context, call func() (T, error)) (T, error) {
	return awaitRemoteOwned(ctx, call, nil, nil)
}

// awaitRemoteOwned runs one blocking transport call. retire owns whatever the
// call acquired once its caller has gone, and interrupt is the owner's way out
// of a request the peer will not answer: closing the subsystem, or the
// connection, that carries it. That close is the only thing that can release the
// handle, channel and goroutine such a request still holds.
func awaitRemoteOwned[T any](ctx context.Context, call func() (T, error), retire func(T), interrupt func()) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	done := make(chan remoteOutcome[T], 1)
	go func() {
		value, err := call()
		done <- remoteOutcome[T]{value: value, err: err}
	}()
	select {
	case result := <-done:
		return result.value, result.err
	case <-ctx.Done():
		go retireRemoteOutcome(done, retire, interrupt)
		return zero, ctx.Err()
	}
}

// awaitRemoteError is awaitRemote for a call that reports only an error.
func awaitRemoteError(ctx context.Context, call func() error) error {
	_, err := awaitRemoteOwned(ctx, func() (struct{}, error) { return struct{}{}, call() }, nil, nil)
	return err
}

// retireRemoteOutcome gives an abandoned call's result an owner. Waiting for it
// is bounded: a request whose peer never answers holds its file mutex and its
// channel until the transport dies, so once the retire budget is spent the
// owning subsystem or connection is closed. The interrupted call then concludes,
// and its result is taken here so a resource that still arrived is released
// rather than dropped.
func retireRemoteOutcome[T any](done <-chan remoteOutcome[T], retire func(T), interrupt func()) {
	timer := time.NewTimer(remoteRetireBudget())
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
	settle := time.NewTimer(remoteRetireBudget())
	defer settle.Stop()
	select {
	case result := <-done:
		if retire != nil {
			retire(result.value)
		}
	case <-settle.C:
	}
}

// sftpOwner is the owning side of one SFTP channel: the channel itself plus how
// to interrupt it when a caller disappears in the middle of an operation.
type sftpOwner struct {
	client    *sftp.Client
	interrupt func()
}

// ownedSFTPClient is the owner of a channel nobody has an interrupt for. It
// still lets a canceled caller return at once, and it still bounds the close of
// a handle it opened, but it cannot interrupt a request the peer withholds.
func ownedSFTPClient(client *sftp.Client) *sftpOwner {
	return &sftpOwner{client: client}
}

// ownedSFTPChannel is the owner of a channel the pooled client holds. A request
// that outlives its caller withholds the channel, so the pooled client supplies
// the interrupt that retires it.
func (c *Client) ownedSFTPChannel(client *sftp.Client) *sftpOwner {
	return &sftpOwner{client: client, interrupt: func() { c.retireSFTPSubsystem(client) }}
}

// run executes a call that acquires nothing, without holding the caller past its
// own deadline.
func (o *sftpOwner) run(ctx context.Context, call func() error) error {
	_, err := awaitRemoteOwned(ctx, func() (struct{}, error) { return struct{}{}, call() }, nil, o.interrupt)
	return err
}

// open acquires a remote file handle. A canceled caller returns at once; the
// handle is closed by whoever ends up owning it.
func (o *sftpOwner) open(ctx context.Context, remotePath string, flags int) (*sftp.File, error) {
	return awaitRemoteOwned(ctx,
		func() (*sftp.File, error) { return o.client.OpenFile(remotePath, flags) },
		o.closeRetiredFile,
		o.interrupt)
}

// closeRetiredFile releases a handle whose caller is gone. The close gets its own
// budget: asking the context that just ended for permission is exactly what left
// the peer holding the handle.
func (o *sftpOwner) closeRetiredFile(file *sftp.File) {
	if file == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteRetireBudget())
	defer cancel()
	_ = o.run(ctx, file.Close)
}

// closeFile releases a handle for a caller that is still live; a caller that has
// already gone hands the close to the retiring owner.
func (o *sftpOwner) closeFile(ctx context.Context, file *sftp.File) {
	if file == nil {
		return
	}
	if ctx.Err() != nil {
		// #nosec G118 -- the close must not inherit the context that just ended;
		// inheriting it is what left the peer holding the handle.
		go o.closeRetiredFile(file)
		return
	}
	_ = o.run(ctx, file.Close)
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
	return sftpUploadOwned(ctx, ownedSFTPClient(client), remotePath, content, mode)
}

// sftpUploadOwned is SFTPUpload for a channel with an owning side, so a canceled
// transfer does not hold a handle the peer still controls.
func sftpUploadOwned(ctx context.Context, owner *sftpOwner, remotePath string, content []byte, mode os.FileMode) error {
	if owner == nil || owner.client == nil {
		return ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	dir := path.Dir(remotePath)
	if err := owner.run(ctx, func() error { return EnsureRemoteDir(owner.client, dir, 0755) }); err != nil {
		return fmt.Errorf("failed to ensure parent directory %s: %w", dir, err)
	}

	f, err := owner.open(ctx, remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer owner.closeFile(ctx, f)

	// Chmod the still-empty file BEFORE writing the payload: the server creates it with its
	// default umask (typically 0644), so a failed chmod must abort before secret bytes reach disk.
	if err := owner.run(ctx, func() error { return owner.client.Chmod(remotePath, mode) }); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", remotePath, err)
	}

	if _, err := awaitRemoteOwned(ctx, func() (int, error) { return f.Write(content) }, nil, owner.interrupt); err != nil {
		return fmt.Errorf("failed to write content to %s: %w", remotePath, err)
	}

	return nil
}

// SFTPDownload reads the complete content of a remote file over SFTP.
func SFTPDownload(ctx context.Context, client *sftp.Client, remotePath string) ([]byte, error) {
	return sftpDownloadOwned(ctx, ownedSFTPClient(client), remotePath)
}

// sftpDownloadOwned is SFTPDownload for a channel with an owning side.
func sftpDownloadOwned(ctx context.Context, owner *sftpOwner, remotePath string) ([]byte, error) {
	if owner == nil || owner.client == nil {
		return nil, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := owner.open(ctx, remotePath, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer owner.closeFile(ctx, f)

	data, err := awaitRemoteOwned(ctx, func() ([]byte, error) { return io.ReadAll(f) }, nil, owner.interrupt)
	if err != nil {
		return nil, fmt.Errorf("failed to read remote file %s: %w", remotePath, err)
	}

	return data, nil
}

// SFTPFileExists checks if a remote file or directory exists over SFTP.
func SFTPFileExists(ctx context.Context, client *sftp.Client, remotePath string) (bool, error) {
	return sftpFileExistsOwned(ctx, ownedSFTPClient(client), remotePath)
}

// sftpFileExistsOwned is SFTPFileExists for a channel with an owning side.
func sftpFileExistsOwned(ctx context.Context, owner *sftpOwner, remotePath string) (bool, error) {
	if owner == nil || owner.client == nil {
		return false, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return false, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	_, err := awaitRemoteOwned(ctx, func() (os.FileInfo, error) { return owner.client.Stat(remotePath) }, nil, owner.interrupt)
	if err == nil {
		return true, nil
	}
	if remotePathMissing(err) {
		return false, nil
	}
	return false, err
}

// remotePathMissing reports whether a stat failure means the path is absent
// rather than unreachable. os.IsNotExist covers the mapping the dependency makes
// of SSH_FX_NO_SUCH_FILE; the text check covers the servers that answer with a
// status message instead.
func remotePathMissing(err error) bool {
	if err == nil {
		return false
	}
	if os.IsNotExist(err) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "not exist")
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
