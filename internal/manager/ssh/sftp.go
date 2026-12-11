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

// awaitRemote waits for one blocking transport call and stops waiting when the
// caller's context ends first. pkg/sftp exposes no context-aware Stat, Chmod,
// Write or Close, so the request itself keeps running on the shared client;
// what changes is that the caller is not held past its own deadline. Abandoning
// a request is safe here: pkg/sftp matches replies to their own request, and
// every call wrapped below reads, creates a directory, or writes a path the
// caller removes when the save fails.
func awaitRemote[T any](ctx context.Context, call func() (T, error)) (T, error) {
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
	case <-ctx.Done():
		return zero, ctx.Err()
	case result := <-done:
		return result.value, result.err
	}
}

// awaitRemoteError is awaitRemote for a call that reports only an error.
func awaitRemoteError(ctx context.Context, call func() error) error {
	_, err := awaitRemote(ctx, func() (struct{}, error) { return struct{}{}, call() })
	return err
}

// openRemoteFile opens a remote file. When the caller's context ends first, the
// handle is released in the background instead of leaking the open file until
// the connection closes.
func openRemoteFile(ctx context.Context, client *sftp.Client, remotePath string, flags int) (*sftp.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type openedFile struct {
		file *sftp.File
		err  error
	}
	done := make(chan openedFile, 1)
	go func() {
		file, err := client.OpenFile(remotePath, flags)
		done <- openedFile{file: file, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if result := <-done; result.file != nil {
				_ = result.file.Close()
			}
		}()
		return nil, ctx.Err()
	case result := <-done:
		return result.file, result.err
	}
}

// closeRemoteFile releases a remote file handle without holding the caller past
// its deadline: a close is a request and waits for its reply.
func closeRemoteFile(ctx context.Context, file *sftp.File) {
	_ = awaitRemoteError(ctx, file.Close)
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
	if err := awaitRemoteError(ctx, func() error { return EnsureRemoteDir(client, dir, 0755) }); err != nil {
		return fmt.Errorf("failed to ensure parent directory %s: %w", dir, err)
	}

	f, err := openRemoteFile(ctx, client, remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer closeRemoteFile(ctx, f)

	// Chmod the still-empty file BEFORE writing the payload: the server creates it with its
	// default umask (typically 0644), so a failed chmod must abort before secret bytes reach disk.
	if err := awaitRemoteError(ctx, func() error { return client.Chmod(remotePath, mode) }); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", remotePath, err)
	}

	if _, err := awaitRemote(ctx, func() (int, error) { return f.Write(content) }); err != nil {
		return fmt.Errorf("failed to write content to %s: %w", remotePath, err)
	}

	return nil
}

// SFTPDownload reads the complete content of a remote file over SFTP.
func SFTPDownload(ctx context.Context, client *sftp.Client, remotePath string) ([]byte, error) {
	if client == nil {
		return nil, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := openRemoteFile(ctx, client, remotePath, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer closeRemoteFile(ctx, f)

	data, err := awaitRemote(ctx, func() ([]byte, error) { return io.ReadAll(f) })
	if err != nil {
		return nil, fmt.Errorf("failed to read remote file %s: %w", remotePath, err)
	}

	return data, nil
}

// SFTPFileExists checks if a remote file or directory exists over SFTP.
func SFTPFileExists(ctx context.Context, client *sftp.Client, remotePath string) (bool, error) {
	if client == nil {
		return false, ErrSFTPNotAvailable
	}
	if strings.TrimSpace(remotePath) == "" {
		return false, ErrEmptyPath
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	_, err := awaitRemote(ctx, func() (os.FileInfo, error) { return client.Stat(remotePath) })
	if err == nil {
		return true, nil
	}

	if os.IsNotExist(err) || errors.Is(err, os.ErrNotExist) || strings.Contains(strings.ToLower(err.Error()), "not exist") || strings.Contains(strings.ToLower(err.Error()), "file does not exist") {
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
