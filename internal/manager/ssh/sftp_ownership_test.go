package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// sftpBlocker holds one designated SFTP exchange until the test releases it.
// Arming it after the subsystem is open is how a peer that accepted the channel
// and then stopped answering one request is produced exactly, and releasing it
// is how that same peer answers late.
type sftpBlocker struct {
	armed   atomic.Bool
	entered chan struct{}
	resume  chan struct{}
	enter   sync.Once
	release sync.Once
}

func newSFTPBlocker() *sftpBlocker {
	return &sftpBlocker{entered: make(chan struct{}), resume: make(chan struct{})}
}

func (b *sftpBlocker) block() {
	if b == nil || !b.armed.Load() {
		return
	}
	b.enter.Do(func() { close(b.entered) })
	<-b.resume
}

// releaseNow lets the held exchange finish; it is safe to call more than once.
func (b *sftpBlocker) releaseNow() {
	if b == nil {
		return
	}
	b.release.Do(func() { close(b.resume) })
}

// gatedChannel stops the peer from reading requests while its gate is armed, so
// every request on that channel stays unanswered without the channel closing.
type gatedChannel struct {
	gossh.Channel
	gate *sftpBlocker
}

func (c gatedChannel) Read(p []byte) (int, error) {
	c.gate.block()
	return c.Channel.Read(p)
}

// gatedReaderAt holds the first transfer read, which is an SSH_FXP_READ the peer
// never answers. Counting Close makes the client's release of the handle visible
// from the peer's side.
type gatedReaderAt struct {
	inner io.ReaderAt
	gate  *sftpBlocker
	peer  *sftpPeer
}

func (r gatedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.gate.block()
	return r.inner.ReadAt(p, off)
}

func (r gatedReaderAt) Close() error {
	if r.peer != nil {
		r.peer.handlesClosed.Add(1)
	}
	if closer, ok := r.inner.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// fixtureFileGet serves the fixture content for every path, so a test never has
// to populate a remote filesystem. Its open gate holds the file open itself,
// which is how a handle is made to arrive after its caller has gone.
type fixtureFileGet struct {
	content    []byte
	openGate   *sftpBlocker
	readerGate *sftpBlocker
	peer       *sftpPeer
}

func (f fixtureFileGet) Fileread(*sftp.Request) (io.ReaderAt, error) {
	f.openGate.block()
	return gatedReaderAt{inner: bytes.NewReader(f.content), gate: f.readerGate, peer: f.peer}, nil
}

// sftpPeer is an in-process SSH peer that serves one SFTP subsystem per channel.
// It counts the subsystem requests it received, so a test can tell a reused
// channel from a replacement one, counts the file handles the client released,
// and can withhold either the subsystem open or the answers to the requests that
// follow it.
type sftpPeer struct {
	content          []byte
	subsystems       atomic.Int64
	handlesClosed    atomic.Int64
	withholdOpen     atomic.Bool
	withheldReleased atomic.Bool
	readGate         *sftpBlocker
	openGate         *sftpBlocker
	readerGate       *sftpBlocker
	stop             chan struct{}
}

// serveChannel answers one session channel: it accepts the SFTP subsystem and
// serves it, withholds the subsystem reply, or serves a channel whose requests
// the read gate stops it from reading.
func (p *sftpPeer) serveChannel(channel gossh.Channel, requests <-chan *gossh.Request) {
	defer func() { _ = channel.Close() }()
	for request := range requests {
		if request.Type != "subsystem" {
			_ = request.Reply(false, nil)
			continue
		}
		p.subsystems.Add(1)
		if p.withholdOpen.Load() {
			// The channel is accepted and the reply never sent. Reading is how the
			// peer sees the client give up on the channel itself: the read returns
			// when the channel is closed under it.
			_, _ = channel.Read(make([]byte, 1))
			p.withheldReleased.Store(true)
			return
		}
		if request.Reply(true, nil) != nil {
			return
		}
		handlers := sftp.InMemHandler()
		handlers.FileGet = fixtureFileGet{content: p.content, openGate: p.openGate, readerGate: p.readerGate, peer: p}
		_ = sftp.NewRequestServer(gatedChannel{Channel: channel, gate: p.readGate}, handlers).Serve()
		return
	}
}

// startSFTPPeer starts the peer and returns it together with a client connected
// to it.
func startSFTPPeer(t *testing.T, content []byte) (*sftpPeer, *Client) {
	t.Helper()
	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	peer := &sftpPeer{
		content:    content,
		readGate:   newSFTPBlocker(),
		openGate:   newSFTPBlocker(),
		readerGate: newSFTPBlocker(),
		stop:       make(chan struct{}),
	}

	served := make(chan struct{})
	go func() {
		defer close(served)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		server, incoming, requests, err := gossh.NewServerConn(connection, serverConfig)
		if err != nil {
			return
		}
		defer func() { _ = server.Close() }()
		go gossh.DiscardRequests(requests)
		for requested := range incoming {
			channel, reqs, err := requested.Accept()
			if err != nil {
				continue
			}
			go peer.serveChannel(channel, reqs)
		}
	}()

	wire, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial sftp fixture: %v", err)
	}
	client := &Client{sshClient: wire}

	t.Cleanup(func() {
		peer.readGate.releaseNow()
		peer.readerGate.releaseNow()
		close(peer.stop)
		_ = client.Close()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("sftp fixture peer did not stop")
		}
	})
	return peer, client
}

// installedSFTP returns the subsystem the client currently serves SFTP from.
func installedSFTP(client *Client) *sftpSubsystem {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.sftpClient
}

// pooledTransportClosed reports whether the client's shared connection entry is
// no longer usable, which is what a replaced transport looks like.
func pooledTransportClosed(client *Client) bool {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.closed || client.sshClient == nil
}

// awaitEntered fails the test if the designated exchange is never reached.
func awaitEntered(t *testing.T, gate *sftpBlocker, what string) {
	t.Helper()
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the peer never received %s", what)
	}
}

// awaitCondition waits for a state the test cannot be signalled about, so a
// bound is asserted instead of assumed.
func awaitCondition(t *testing.T, within time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v", what, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSFTPLiveTransferUnchanged is the control: a transfer whose caller stays
// live returns the exact bytes through one subsystem, so the counted subsystem
// requests below prove a replacement rather than a second channel.
func TestSFTPLiveTransferUnchanged(t *testing.T) {
	content := []byte("  leading blanks kept\ntrailing newline kept\n")
	peer, client := startSFTPPeer(t, content)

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

// TestSFTPCancelledTransferReleasesTheCaller proves a transfer whose peer
// withholds its read does not hold the caller past the caller's own deadline.
// Releasing the peer afterwards proves the retirement is not over-eager: the
// subsystem the request was carried on still serves the connection, and the next
// transfer returns its exact bytes without opening another channel.
func TestSFTPCancelledTransferReleasesTheCaller(t *testing.T) {
	content := []byte("server:\n  interface: 0.0.0.0@53\n")
	peer, client := startSFTPPeer(t, content)

	peer.readerGate.armed.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/stalled.conf")
		result <- err
	}()
	awaitEntered(t, peer.readerGate, "the stalled read")

	stalled := installedSFTP(client)
	if stalled == nil {
		cancel()
		peer.readerGate.releaseNow()
		t.Fatal("the fixture never installed a subsystem")
	}
	cancel()

	select {
	case err := <-result:
		if err == nil {
			peer.readerGate.releaseNow()
			t.Fatal("a cancelled transfer returned no error")
		}
		if !errors.Is(err, context.Canceled) {
			peer.readerGate.releaseNow()
			t.Fatalf("cancelled transfer returned %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		peer.readerGate.releaseNow()
		t.Fatal("the cancelled transfer was held by a peer that never answered its read")
	}
	peer.readerGate.releaseNow()

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the connection did not stay usable: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, content)
	}
	if again := installedSFTP(client); again != stalled {
		t.Fatal("a late answer retired a subsystem that was still serving the connection")
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1 (the late answer needed no replacement)", n)
	}
}

// TestSFTPUnansweredTransferRetiresOnlyItsChannel proves that a transfer the peer
// never answers costs only the channel that carried it: the subsystem is retired
// and the next operation opens a fresh channel on the same pooled transport. The
// transport itself is shared with unrelated commands, so ending it here would
// destroy a terminal result another caller is still waiting for.
func TestSFTPUnansweredTransferRetiresOnlyItsChannel(t *testing.T) {
	content := []byte("no answer\n")
	peer, client := startSFTPPeer(t, content)

	peer.readerGate.armed.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/stalled.conf")
		result <- err
	}()
	awaitEntered(t, peer.readerGate, "the stalled read")
	stalled := installedSFTP(client)
	cancel()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a cancelled transfer returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the cancelled transfer was held by a peer that never answered its read")
	}

	awaitCondition(t, 15*time.Second, "the subsystem carrying the unanswered read was retired", func() bool {
		return installedSFTP(client) != stalled
	})
	if pooledTransportClosed(client) {
		t.Fatal("a stall confined to the SFTP channel retired the shared transport")
	}

	peer.readerGate.releaseNow()
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the pooled transport stopped serving after an SFTP stall: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the wedged channel was not replaced", n)
	}
}

// TestSFTPUnansweredCachedProbeReleasesTheCaller proves the cached subsystem
// probe is bounded by the caller: a peer that stops answering it must not hold
// the operation, and the wedged channel is retired so the pooled transport can
// carry a fresh one instead of being parked behind it.
func TestSFTPUnansweredCachedProbeReleasesTheCaller(t *testing.T) {
	content := []byte("server:\n  verbosity: 2\n")
	peer, client := startSFTPPeer(t, content)

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/healthy.conf"); err != nil {
		t.Fatalf("healthy transfer: %v", err)
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1 before the peer stops answering", n)
	}

	peer.readGate.armed.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/probe.conf")
		result <- err
	}()
	awaitEntered(t, peer.readGate, "the cached subsystem probe")
	stalled := installedSFTP(client)
	cancel()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a cancelled probe returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the cached subsystem probe was held by a peer that never answered it")
	}

	awaitCondition(t, 15*time.Second, "the subsystem carrying the unanswered probe was retired", func() bool {
		return installedSFTP(client) != stalled
	})
	if pooledTransportClosed(client) {
		t.Fatal("a stalled probe retired the shared transport")
	}

	peer.readGate.releaseNow()
	afterCtx, afterCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer afterCancel()
	if _, err := client.DownloadFile(afterCtx, "/after.conf"); err != nil {
		t.Fatalf("the pooled transport stopped serving after a stalled probe: %v", err)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the wedged channel was not replaced", n)
	}
}

// TestSFTPLateHandleIsReleased proves the handle of an abandoned open has an
// owner. The peer answers the open after the caller left, and the handle it
// created is closed from the peer's own side instead of being leaked for as long
// as the pooled connection is reused.
func TestSFTPLateHandleIsReleased(t *testing.T) {
	content := []byte("late answer\n")
	peer, client := startSFTPPeer(t, content)

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/warm.conf"); err != nil {
		t.Fatalf("warm transfer: %v", err)
	}
	before := peer.handlesClosed.Load()

	// Hold the open itself: the caller leaves before the peer hands out a handle.
	peer.openGate.armed.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/late.conf")
		result <- err
	}()
	awaitEntered(t, peer.openGate, "the file open")
	cancel()

	select {
	case err := <-result:
		if err == nil {
			peer.openGate.releaseNow()
			t.Fatal("an abandoned open returned no error")
		}
	case <-time.After(3 * time.Second):
		peer.openGate.releaseNow()
		t.Fatal("the abandoned open held the caller")
	}
	peer.openGate.releaseNow()

	awaitCondition(t, 15*time.Second, "the handle that arrived after its caller left was closed", func() bool {
		return peer.handlesClosed.Load() > before
	})
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1: a late handle needs no replacement channel", n)
	}
}

// TestSFTPUnansweredSubsystemOpenReleasesTheChannel proves the subsystem open is
// bounded too, and released by the owner of the channel rather than by ending the
// connection: the peer accepts the channel and never answers the subsystem
// request, so the client closes that channel and keeps the transport.
func TestSFTPUnansweredSubsystemOpenReleasesTheChannel(t *testing.T) {
	peer, client := startSFTPPeer(t, []byte("unused\n"))
	peer.withholdOpen.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	started := time.Now()
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/unbound.conf")
		result <- err
	}()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("an unfinished subsystem open returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the caller was held past its own deadline by an unfinished subsystem open")
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("unfinished subsystem open held the caller for %v", elapsed)
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1", n)
	}

	awaitCondition(t, 15*time.Second, "the channel the peer never answered the open on was closed", func() bool {
		return peer.withheldReleased.Load()
	})
	if pooledTransportClosed(client) {
		t.Fatal("an unfinished subsystem open retired the shared transport")
	}

	peer.withholdOpen.Store(false)
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/unbound.conf"); err != nil {
		t.Fatalf("the pooled transport stopped serving after an unfinished open: %v", err)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the withheld channel was not replaced", n)
	}
}

// TestSFTPRetiredSubsystemRefusesItsChannel proves the ownership decision on the
// other side of an open: a subsystem retired before the peer confirms its channel
// refuses that channel instead of keeping it. The channel open itself belongs to
// the transport's own liveness policy; anything that arrives afterwards belongs
// to the subsystem and is released by it.
func TestSFTPRetiredSubsystemRefusesItsChannel(t *testing.T) {
	peer, client := startSFTPPeer(t, []byte("unused\n"))
	transport := client.GetUnderlyingClient()
	if transport == nil {
		t.Fatal("the fixture has no transport")
	}

	subsystem := &sftpSubsystem{}
	subsystem.close()

	opened, err := subsystem.open(transport)
	if opened != nil {
		t.Fatal("a retired subsystem adopted a channel that opened after it")
	}
	if !errors.Is(err, errSFTPSubsystemRetired) {
		t.Fatalf("opening a retired subsystem returned %v, want errSFTPSubsystemRetired", err)
	}
	if n := peer.subsystems.Load(); n != 0 {
		t.Fatalf("subsystem requests = %d, want 0: a retired subsystem must not request one", n)
	}
}

// TestSFTPPathAbsentClassification pins the predicate that decides whether a
// stat failure means "no such file" or "could not ask", so a transfer cannot
// report an unreachable path as absent.
func TestSFTPPathAbsentClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"not exist sentinel", os.ErrNotExist, true},
		{"wrapped not exist", fmt.Errorf("stat: %w", os.ErrNotExist), true},
		{"peer text", errors.New("file does not exist"), true},
		{"peer text without prefix", errors.New("no such file, path does not exist"), true},
		{"unreachable", errors.New("connection lost"), false},
		{"closed channel", errors.New("EOF"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sftpPathAbsent(tc.err); got != tc.want {
				t.Fatalf("sftpPathAbsent(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
