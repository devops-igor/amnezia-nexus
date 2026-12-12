package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// TestSFTPCancelledReadReleasesTheHandleAndTheChannel is the fast half of the
// cancellation regression: with a shortened retirement budget it proves the same
// guarantee as the production-budget test (caller returns, channel is released,
// a fresh subsystem serves the connection) without waiting out the real budget.
func TestSFTPCancelledReadReleasesTheHandleAndTheChannel(t *testing.T) {
	previous := remoteRetireBudgetNanos.Swap(int64(150 * time.Millisecond))

	t.Cleanup(func() { remoteRetireBudgetNanos.Store(previous) })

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
	cancel()

	select {
	case err := <-result:
		if err == nil {
			close(reader.resume)
			t.Fatal("a cancelled transfer returned no error")
		}
	case <-time.After(2 * time.Second):
		close(reader.resume)
		t.Fatal("the cancelled transfer was held by a peer that never answered its READ")
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		client.mu.Lock()
		released := client.sftpClient != stalled
		client.mu.Unlock()
		if released || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	client.mu.Lock()
	released := client.sftpClient != stalled
	client.mu.Unlock()
	if !released {
		close(reader.resume)
		t.Fatal("the subsystem holding the unanswered READ was not retired")
	}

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
	if _, err := client.DownloadFile(liveCtx, "/healthy.conf"); err != nil {
		close(reader.resume)
		t.Fatalf("the connection did not serve a fresh subsystem: %v", err)
	}
	if got := peer.subsystems.Load(); got != 2 {
		close(reader.resume)
		t.Fatalf("subsystem requests = %d, want 2 (retired then replaced)", got)
	}
	close(reader.resume)
}

// TestSFTPStalledReadReleasesTheHandleWhenThePeerAnswersLate proves the other
// half: when the peer does answer after the caller is gone, the retired handle is
// closed and the connection stays usable.
func TestSFTPStalledReadReleasesTheHandleWhenThePeerAnswersLate(t *testing.T) {
	previous := remoteRetireBudgetNanos.Swap(int64(150 * time.Millisecond))

	t.Cleanup(func() { remoteRetireBudgetNanos.Store(previous) })

	reader := &sftpFixtureReader{
		content:   []byte("server:\n  verbosity: 2\n"),
		blockPath: "/stalled.conf",
		entered:   make(chan struct{}),
		resume:    make(chan struct{}),
	}
	client, _ := startSFTPFixturePeer(t, reader)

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
		t.Fatal("the peer never received the stalled READ")
	}
	// Let the peer answer, then abandon the caller: the result is released by
	// its owner rather than dropped.
	close(reader.resume)
	select {
	case <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("the transfer did not return")
	}
	cancel()
	time.Sleep(3 * remoteRetireBudget())

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/healthy.conf"); err != nil {
		t.Fatalf("the connection did not stay usable: %v", err)
	}
}

// TestSFTPEmptyPathIsRejected keeps the argument guard on every transfer
// function, including the owning variants the pooled client uses.
func TestSFTPEmptyPathIsRejected(t *testing.T) {
	reader := &sftpFixtureReader{content: []byte("x"), entered: make(chan struct{}), resume: make(chan struct{})}
	client, _ := startSFTPFixturePeer(t, reader)
	subsystem, err := client.getSFTP(context.Background())
	if err != nil {
		t.Fatalf("open subsystem: %v", err)
	}
	owner := ownedSFTPClient(subsystem)
	if err := sftpUploadOwned(context.Background(), owner, "  ", []byte("x"), 0600); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("upload with an empty path returned %v, want ErrEmptyPath", err)
	}
	if _, err := sftpDownloadOwned(context.Background(), owner, ""); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("download with an empty path returned %v, want ErrEmptyPath", err)
	}
	if _, err := sftpFileExistsOwned(context.Background(), owner, " "); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("exists with an empty path returned %v, want ErrEmptyPath", err)
	}
	if err := SFTPUpload(context.Background(), nil, "/x", nil, 0600); !errors.Is(err, ErrSFTPNotAvailable) {
		t.Fatalf("upload without a client returned %v, want ErrSFTPNotAvailable", err)
	}
}

// TestRemotePathMissingClassification pins the absence classifier that decides
// whether a stat failure means "no such file" or "could not ask".
func TestRemotePathMissingClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"not exist sentinel", os.ErrNotExist, true},
		{"wrapped not exist", fmt.Errorf("stat: %w", os.ErrNotExist), true},
		{"peer text", errors.New("file does not exist"), true},
		{"unreachable", errors.New("connection lost"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := remotePathMissing(tc.err); got != tc.want {
				t.Fatalf("remotePathMissing(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestSFTPSubsystemRequestLossIsBounded proves a subsystem request the peer never
// answers does not hold its caller: the caller stops waiting at its own deadline
// and the connection that owns the unfinished open is retired, so the pool can
// replace it.
func TestSFTPSubsystemRequestLossIsBounded(t *testing.T) {
	previous := remoteRetireBudgetNanos.Swap(int64(200 * time.Millisecond))
	t.Cleanup(func() { remoteRetireBudgetNanos.Store(previous) })

	requested := make(chan struct{})
	stop := make(chan struct{})
	signer := fixtureSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	peerClosed := make(chan struct{})
	go func() {
		defer close(peerClosed)
		peer, err := listener.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		server, incoming, requests, err := gossh.NewServerConn(peer, serverConfig)
		if err != nil {
			return
		}
		defer server.Close()
		go gossh.DiscardRequests(requests)
		channel, ok := <-incoming
		if !ok {
			return
		}
		accepted, reqs, err := channel.Accept()
		if err != nil {
			return
		}
		defer accepted.Close()
		request, ok := <-reqs
		if !ok || request.Type != "subsystem" {
			return
		}
		close(requested)
		// Never reply: the subsystem open stays unfinished until the client
		// retires the connection.
		select {
		case <-stop:
		case <-time.After(5 * time.Second):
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

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.FileExists(ctx, "/stalled/unbound.conf")
		result <- err
	}()

	select {
	case <-requested:
	case <-time.After(2 * time.Second):
		_ = wire.Close()
		t.Fatal("the peer never received the subsystem request")
	}
	var callErr error
	select {
	case callErr = <-result:
	case <-time.After(2 * time.Second):
		_ = wire.Close()
		t.Fatal("the caller was held past its own deadline by an unfinished subsystem open")
	}
	if callErr == nil {
		_ = wire.Close()
		t.Fatal("an unfinished subsystem open returned no error")
	}

	deadline := time.Now().Add(3 * time.Second)
	for !client.isClosedForTest() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !client.isClosedForTest() {
		_ = wire.Close()
		t.Fatal("the connection owning the unfinished subsystem open was not retired")
	}
	close(stop)
	select {
	case <-peerClosed:
	case <-time.After(3 * time.Second):
	}
	if _, err := sftp.NewClient(wire); err == nil {
		t.Fatal("the retired connection still serves a new subsystem")
	}
}
