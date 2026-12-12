package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// sftpFixtureReader serves file content for one path and can block the first
// read of a designated path, which is how a peer that stopped answering one
// request looks.
type sftpFixtureReader struct {
	content   []byte
	blockPath string
	entered   chan struct{}
	resume    chan struct{}
	enterOnce sync.Once
}

func (r *sftpFixtureReader) Fileread(request *sftp.Request) (io.ReaderAt, error) {
	if r.blockPath != "" && path.Base(request.Filepath) == path.Base(r.blockPath) {
		return blockingReaderAt{reader: r}, nil
	}
	return bytes.NewReader(r.content), nil
}

func (r *sftpFixtureReader) block([]byte, int64) (int, error) {
	r.enterOnce.Do(func() { close(r.entered) })
	<-r.resume
	return 0, io.EOF
}

type blockingReaderAt struct{ reader *sftpFixtureReader }

func (b blockingReaderAt) ReadAt(p []byte, off int64) (int, error) { return b.reader.block(p, off) }

// sftpFixturePeer is an in-process SSH peer that serves one SFTP subsystem per
// channel and counts them.
type sftpFixturePeer struct {
	subsystems atomic.Int64
}

// startSFTPFixturePeer starts the peer and returns a client connected to it.
func startSFTPFixturePeer(t *testing.T, reader *sftpFixtureReader) (*Client, *sftpFixturePeer) {
	t.Helper()
	signer := fixtureSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	peer := &sftpFixturePeer{}
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, incoming, requests, err := gossh.NewServerConn(conn, serverConfig)
		if err != nil {
			return
		}
		defer server.Close()
		go gossh.DiscardRequests(requests)
		for channel := range incoming {
			accepted, reqs, err := channel.Accept()
			if err != nil {
				continue
			}
			go func(accepted gossh.Channel, reqs <-chan *gossh.Request) {
				defer accepted.Close()
				for request := range reqs {
					if request.Type != "subsystem" {
						_ = request.Reply(false, nil)
						continue
					}
					peer.subsystems.Add(1)
					if request.Reply(true, nil) != nil {
						return
					}
					handlers := sftp.InMemHandler()
					handlers.FileGet = reader
					_ = sftp.NewRequestServer(accepted, handlers).Serve()
					return
				}
			}(accepted, reqs)
		}
	}()

	wire, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial fixture: %v", err)
	}
	client := &Client{sshClient: wire}
	t.Cleanup(func() {
		_ = client.Close()
		<-served
	})
	return client, peer
}

// TestSFTPCancelledReadReleasesTheHandleInBoundedTime proves a transfer whose
// peer never answers its READ neither holds the caller nor keeps the handle: the
// caller returns at its own deadline, and the subsystem that carries the request
// is retired within the transport's own retirement budget, so the pooled
// connection serves a fresh subsystem afterwards. Waiting alone is not the
// guarantee measured here: this asserts that the channel carrying the stalled
// request is actually released, and that the connection survives.
func TestSFTPCancelledReadReleasesTheHandleInBoundedTime(t *testing.T) {
	content := []byte("server:\n  interface: 0.0.0.0@53\n")
	reader := &sftpFixtureReader{
		content:   content,
		blockPath: "/stalled.conf",
		entered:   make(chan struct{}),
		resume:    make(chan struct{}),
	}
	client, peer := startSFTPFixturePeer(t, reader)

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/stalled.conf")
		result <- err
	}()

	select {
	case <-reader.entered:
	case <-time.After(2 * time.Second):
		cancel()
		close(reader.resume)
		t.Fatal("the peer never received the stalled READ")
	}
	client.mu.Lock()
	stalled := client.sftpClient
	client.mu.Unlock()
	if stalled == nil {
		cancel()
		close(reader.resume)
		t.Fatal("the fixture never installed a subsystem")
	}
	cancel()

	var got error
	select {
	case got = <-result:
	case <-time.After(2 * time.Second):
		close(reader.resume)
		t.Fatal("the cancelled transfer was held by a peer that never answered its READ")
	}
	if !errors.Is(got, context.Canceled) {
		close(reader.resume)
		t.Fatalf("cancelled transfer returned %v, want context.Canceled", got)
	}

	// The retirement budget is the transport's own, not one this test chose, so
	// this is the guarantee a production caller gets.
	deadline := time.Now().Add(15 * time.Second)
	for {
		client.mu.Lock()
		released := client.sftpClient != stalled
		client.mu.Unlock()
		if released || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	client.mu.Lock()
	released := client.sftpClient != stalled
	client.mu.Unlock()
	if !released {
		close(reader.resume)
		t.Fatal("the subsystem holding the unanswered READ was never retired")
	}

	// A request against the retired subsystem must fail rather than wait for a
	// peer that stopped answering, which is what proves the channel was closed.
	probe := make(chan error, 1)
	go func() {
		_, err := stalled.Getwd()
		probe <- err
	}()
	select {
	case err := <-probe:
		if err == nil {
			close(reader.resume)
			t.Fatal("the retired subsystem still serves requests")
		}
	case <-time.After(3 * time.Second):
		close(reader.resume)
		t.Fatal("the retired subsystem did not release its channel")
	}

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer liveCancel()
	healthy, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		close(reader.resume)
		t.Fatalf("the connection did not serve a fresh subsystem: %v", err)
	}
	if !bytes.Equal(healthy, content) {
		close(reader.resume)
		t.Fatalf("fresh subsystem returned %q, want %q", healthy, content)
	}
	if got := peer.subsystems.Load(); got != 2 {
		close(reader.resume)
		t.Fatalf("subsystem requests = %d, want 2 (retired then replaced)", got)
	}
	close(reader.resume)
}

// TestSFTPLiveTransferUnchanged is the control: a transfer whose caller stays
// live returns the exact bytes through one subsystem.
func TestSFTPLiveTransferUnchanged(t *testing.T) {
	content := []byte("  leading blanks kept\ntrailing newline kept\n")
	reader := &sftpFixtureReader{content: content, entered: make(chan struct{}), resume: make(chan struct{})}
	client, peer := startSFTPFixturePeer(t, reader)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := client.DownloadFile(ctx, "/unbound.conf")
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("downloaded %q, want %q", got, content)
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1 for a live transfer", n)
	}
}

// TestClientCancellationReleasesTheCaller proves that an operation whose caller
// stops waiting returns on its own deadline instead of on the peer's reply.
func TestClientCancellationReleasesTheCaller(t *testing.T) {
	server := NewMockSSHServer(t, "root", "pass")
	defer server.Close()
	server.SetHangCommands(true)

	client := cancelledDial(t, server)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, _, _, err := client.RunSudoCommand(ctx, "docker restart amnezia-dns")
	if err == nil {
		t.Fatal("a stalled command returned no error")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("stalled command returned after %v; the caller was held past its deadline", elapsed)
	}
}

// TestClientUncancelledTransportUnchanged is the control: a caller whose context
// stays live gets exactly today's byte behaviour.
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
	remotePath := "/tmp/nexus-ownership-control.conf"
	if err := client.UploadFile(ctx, remotePath, payload, 0640); err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	downloaded, err := client.DownloadFile(ctx, remotePath)
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if string(downloaded) != string(payload) {
		t.Fatalf("downloaded bytes = %q, want %q", downloaded, payload)
	}
}

// cancelledDial connects a client to a mock peer.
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
