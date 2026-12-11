package ssh

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// cancelledDial connects a client to a mock peer and fails the test if the
// handshake cannot be completed.
func cancelledDial(t *testing.T, server *MockSSHServer) *Client {
	t.Helper()
	client, err := Dial(context.Background(), Config{
		Host:            server.Host(),
		Port:            server.Port(),
		User:            "root",
		Password:        "pass",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	return client
}

// TestClientCancellationReleasesTheCaller proves that an operation whose caller
// stops waiting returns on its own deadline instead of on the peer's reply. A
// command and each SFTP round trip cannot be cancelled once they are written to
// the transport, so without this the caller, its remote lock and the response
// that should carry its outcome are held for as long as the peer stays silent.
func TestClientCancellationReleasesTheCaller(t *testing.T) {
	const bound = 250 * time.Millisecond

	cases := []struct {
		name  string
		stall func(*MockSSHServer)
		call  func(context.Context, *Client) error
	}{
		{
			name:  "command",
			stall: func(server *MockSSHServer) { server.SetHangCommands(true) },
			call: func(ctx context.Context, client *Client) error {
				_, _, _, err := client.RunSudoCommand(ctx, "docker restart amnezia-dns")
				return err
			},
		},
		{
			name:  "file-exists",
			stall: func(server *MockSSHServer) { server.SetHangSFTP(true) },
			call: func(ctx context.Context, client *Client) error {
				_, err := client.FileExists(ctx, "/stalled/unbound.conf")
				return err
			},
		},
		{
			name:  "upload",
			stall: func(server *MockSSHServer) { server.SetHangSFTP(true) },
			call: func(ctx context.Context, client *Client) error {
				return client.UploadFile(ctx, "/stalled/unbound.conf", []byte("server:\n"), 0600)
			},
		},
		{
			name:  "download",
			stall: func(server *MockSSHServer) { server.SetHangSFTP(true) },
			call: func(ctx context.Context, client *Client) error {
				_, err := client.DownloadFile(ctx, "/stalled/unbound.conf")
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := NewMockSSHServer(t, "root", "pass")
			defer server.Close()
			tc.stall(server)

			client := cancelledDial(t, server)
			defer client.Close()

			ctx, cancel := context.WithTimeout(context.Background(), bound)
			defer cancel()

			started := time.Now()
			err := tc.call(ctx, client)
			elapsed := time.Since(started)

			if err == nil {
				t.Fatalf("a stalled %s returned no error", tc.name)
			}
			if !errors.Is(err, ErrCommandTimeout) && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("stalled %s reported %v, want the caller's deadline", tc.name, err)
			}
			// The peer stays silent for mockStallDuration, so any run that
			// waited for it is clearly separated from one that gave up.
			if elapsed > 2*time.Second {
				t.Fatalf("stalled %s returned after %v; the caller was held past its %v deadline", tc.name, elapsed, bound)
			}
		})
	}
}

// TestClientUncancelledTransportUnchanged is the control for the test above: a
// caller whose context stays live gets exactly today's behaviour, including the
// exact bytes an upload writes and a download returns.
func TestClientUncancelledTransportUnchanged(t *testing.T) {
	server := NewMockSSHServer(t, "root", "pass")
	defer server.Close()

	client := cancelledDial(t, server)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	stdout, stderr, code, err := client.RunSudoCommand(ctx, "echo control")
	if err != nil || code != 0 {
		t.Fatalf("live command failed: code=%d stderr=%q err=%v", code, stderr, err)
	}
	if stdout != "control" {
		t.Fatalf("live command output = %q, want %q", stdout, "control")
	}

	payload := []byte("  keep leading blanks\nand a trailing newline\n")
	remotePath := filepath.Join(server.BaseDir(), "etc", "unbound", "unbound.conf")

	exists, err := client.FileExists(ctx, remotePath)
	if err != nil || exists {
		t.Fatalf("FileExists before upload = (%v, %v), want (false, nil)", exists, err)
	}
	if err := client.UploadFile(ctx, remotePath, payload, 0640); err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	exists, err = client.FileExists(ctx, remotePath)
	if err != nil || !exists {
		t.Fatalf("FileExists after upload = (%v, %v), want (true, nil)", exists, err)
	}
	stored, err := server.ReadFile(filepath.Join("etc", "unbound", "unbound.conf"))
	if err != nil {
		t.Fatalf("read stored file: %v", err)
	}
	if string(stored) != string(payload) {
		t.Fatalf("stored bytes = %q, want %q", stored, payload)
	}
	downloaded, err := client.DownloadFile(ctx, remotePath)
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if string(downloaded) != string(payload) {
		t.Fatalf("downloaded bytes = %q, want %q", downloaded, payload)
	}
}
