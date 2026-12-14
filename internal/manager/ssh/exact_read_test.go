package ssh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// serveBase64 models what the host's `base64` command answers: it reads the mock
// host's own filesystem, so the bytes a read returns are the bytes the fixture
// stored rather than a canned reply.
func serveBase64(t *testing.T, server *MockSSHServer) {
	t.Helper()
	server.SetCommandHandler("base64 ", func(cmd string, _ []byte) (string, string, int) {
		args := splitShellArgs(unwrapCommand(cmd))
		if len(args) != 2 {
			return "", "base64: missing operand", 1
		}
		stored, err := os.ReadFile(server.resolvePath(args[1]))
		if err != nil {
			return "", err.Error(), 1
		}
		return base64.StdEncoding.EncodeToString(stored), "", 0
	})
}

// TestReadFileExactReturnsStoredBytes proves the privileged read returns the
// stored document byte for byte, and that the transport it replaces does not: the
// shared command runner trims every reply, so a plain `cat` read of a
// newline-terminated file comes back without its last byte.
//
// The documents are stand-ins written to the path the panel manages for MTProxyL
// settings (/opt/mtproxyl/settings.conf). The bytes are irrelevant to the property
// under test — fidelity — so no case here claims to model that file's grammar.
func TestReadFileExactReturnsStoredBytes(t *testing.T) {
	server := NewMockSSHServer(t, "root", "pass")
	defer server.Close()
	serveBase64(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := Dial(ctx, Config{
		Host:            server.Host(),
		Port:            server.Port(),
		User:            "root",
		Password:        "pass",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to dial mock server: %v", err)
	}
	defer client.Close()

	cases := []struct {
		name        string
		stored      []byte
		catTrimmed  bool
		description string
	}{
		{
			name:        "newline terminated last line",
			stored:      []byte("stand-in line one\nstand-in line two\n"),
			catTrimmed:  true,
			description: "the last line ends with a newline, which the trimmed reply loses",
		},
		{
			name:        "no trailing newline",
			stored:      []byte("stand-in line one\nstand-in line two"),
			catTrimmed:  false,
			description: "nothing to trim, so the trimmed reply already matches",
		},
		{
			name:        "trailing indentation survives",
			stored:      []byte("stand-in line one\n# keep this block\n\n"),
			catTrimmed:  true,
			description: "a blank last line and its newline are part of the file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relPath := filepath.Join("opt", "mtproxyl", "settings.conf")
			remotePath := filepath.Join(server.BaseDir(), relPath)
			if err := os.MkdirAll(filepath.Dir(remotePath), 0o755); err != nil {
				t.Fatalf("prepare settings directory: %v", err)
			}
			if err := os.WriteFile(remotePath, tc.stored, 0o600); err != nil {
				t.Fatalf("write settings file: %v", err)
			}

			got, err := ReadFileExact(ctx, client, remotePath)
			if err != nil {
				t.Fatalf("ReadFileExact failed: %v", err)
			}
			if !bytes.Equal(got, tc.stored) {
				t.Fatalf("read did not return the stored bytes (%s): got %q, want %q", tc.description, got, tc.stored)
			}

			// Paired control: the same file through the shared command runner.
			// Where the two differ, the trim the exact read avoids is the cause.
			trimmed, _, code, catErr := client.RunSudoCommand(ctx, "cat "+remotePath)
			if catErr != nil || code != 0 {
				t.Fatalf("control cat failed (code %d): %v", code, catErr)
			}
			if differs := !bytes.Equal([]byte(trimmed), tc.stored); differs != tc.catTrimmed {
				t.Fatalf("control cat differs from the stored bytes = %v, want %v (cat %q, stored %q)",
					differs, tc.catTrimmed, trimmed, tc.stored)
			}
		})
	}
}

// TestReadFileExactRefusesUnreadableFile proves a file the transport cannot read
// produces an error and no content, so no caller can publish placeholder text
// a save would write back.
func TestReadFileExactRefusesUnreadableFile(t *testing.T) {
	server := NewMockSSHServer(t, "root", "pass")
	defer server.Close()
	serveBase64(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := Dial(ctx, Config{
		Host:            server.Host(),
		Port:            server.Port(),
		User:            "root",
		Password:        "pass",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to dial mock server: %v", err)
	}
	defer client.Close()

	missing := filepath.Join(server.BaseDir(), "opt", "mtproxyl", "settings.conf")
	stored, err := ReadFileExact(ctx, client, missing)
	if err == nil {
		t.Fatalf("read of an unreadable file returned no error and %q", stored)
	}
	if len(stored) != 0 {
		t.Fatalf("read of an unreadable file returned content %q", stored)
	}

	if _, err := ReadFileExact(ctx, nil, missing); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("read without a client = %v, want ErrNotConnected", err)
	}
}

// TestDecodeBase64Envelope covers the envelope shapes an encoder can produce and
// the refusal of an envelope that does not decode.
func TestDecodeBase64Envelope(t *testing.T) {
	stored := []byte("stand-in line one\nstand-in line two\n")

	encoded := base64.StdEncoding.EncodeToString(stored)
	const wrapWidth = 12
	var wrappedLines []string
	for len(encoded) > wrapWidth {
		wrappedLines = append(wrappedLines, encoded[:wrapWidth])
		encoded = encoded[wrapWidth:]
	}
	wrappedLines = append(wrappedLines, encoded)

	got, err := decodeBase64Envelope(strings.Join(wrappedLines, "\r\n") + "\n")
	if err != nil {
		t.Fatalf("decode of a wrapped envelope failed: %v", err)
	}
	if !bytes.Equal(got, stored) {
		t.Fatalf("wrapped envelope decoded to %q, want %q", got, stored)
	}

	if _, err := decodeBase64Envelope("not base64 !!"); err == nil {
		t.Fatal("decode of an invalid envelope returned no error")
	}
}
