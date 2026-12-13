package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// retirementPeer is one authenticated SSH connection serving an SFTP subsystem
// and an exec channel, with a gate at each point a retirement decision depends
// on: the second chunk of an upload, the file CLOSE that follows a rejected
// write, the read of a transfer, and an acknowledged command. Holding one of
// them is how the peer is made to stop answering exactly that exchange while the
// rest of the connection stays healthy.
type retirementPeer struct {
	content    []byte
	subsystems atomic.Int64
	accepted   atomic.Int64
	handleShut atomic.Bool
	second     *sftpBlocker
	fileClose  *sftpBlocker
	readGate   *sftpBlocker
	execGate   *sftpBlocker
	stop       chan struct{}
}

// retirementPut accepts the first chunk of an upload, holds and then rejects the
// next one, and holds the peer's file close afterwards.
type retirementPut struct {
	inner    io.WriterAt
	peer     *retirementPeer
	failNext bool
}

func (w *retirementPut) WriteAt(b []byte, off int64) (int, error) {
	if w.failNext && off > 0 && w.peer.second.armed.Load() {
		w.peer.second.block()
		return 0, errors.New("fixture storage rejected the second chunk")
	}
	n, err := w.inner.WriteAt(b, off)
	w.peer.accepted.Add(int64(n))
	return n, err
}

func (w *retirementPut) Close() error {
	w.peer.fileClose.block()
	w.peer.handleShut.Store(true)
	if closer, ok := w.inner.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// retirementPutHandler hands each upload its own writer, so the gates the peer
// holds are the ones the test armed for that transfer.
type retirementPutHandler struct {
	base sftp.FileWriter
	peer *retirementPeer
}

func (h retirementPutHandler) Filewrite(request *sftp.Request) (io.WriterAt, error) {
	inner, err := h.base.Filewrite(request)
	if err != nil {
		return nil, err
	}
	return &retirementPut{inner: inner, peer: h.peer, failNext: true}, nil
}

// startRetirementPeer starts the peer and returns it with a client connected to
// it.
func startRetirementPeer(t *testing.T) (*retirementPeer, *Client) {
	t.Helper()
	peer := &retirementPeer{
		content:   []byte("fixture content\n"),
		second:    newSFTPBlocker(),
		fileClose: newSFTPBlocker(),
		readGate:  newSFTPBlocker(),
		execGate:  newSFTPBlocker(),
		stop:      make(chan struct{}),
	}

	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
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
			channel, channelRequests, err := requested.Accept()
			if err != nil {
				continue
			}
			go peer.serve(channel, channelRequests)
		}
	}()

	wire, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial retirement fixture: %v", err)
	}
	client := &Client{sshClient: wire}

	t.Cleanup(func() {
		peer.second.releaseNow()
		peer.fileClose.releaseNow()
		peer.readGate.releaseNow()
		peer.execGate.releaseNow()
		close(peer.stop)
		_ = client.Close()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("retirement fixture peer did not stop")
		}
	})
	return peer, client
}

// serve answers one session channel with the SFTP subsystem or with an exec that
// is acknowledged before it is allowed to report its exit status.
func (p *retirementPeer) serve(channel gossh.Channel, requests <-chan *gossh.Request) {
	defer func() { _ = channel.Close() }()
	for request := range requests {
		switch request.Type {
		case "subsystem":
			p.subsystems.Add(1)
			if request.Reply(true, nil) != nil {
				return
			}
			handlers := sftp.InMemHandler()
			handlers.FilePut = retirementPutHandler{base: handlers.FilePut, peer: p}
			handlers.FileGet = fixtureFileGet{content: p.content, readerGate: p.readGate}
			_ = sftp.NewRequestServer(channel, handlers).Serve()
			return
		case "exec":
			if request.Reply(true, nil) != nil {
				return
			}
			p.execGate.block()
			_, _ = channel.Write([]byte("fixture terminal output\n"))
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			_ = request.Reply(false, nil)
		}
	}
}

// awaitResultWithin reads one operation's result, failing the test if the
// operation is still running when the bound expires.
func awaitResultWithin(t *testing.T, within time.Duration, what string, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(within):
		t.Fatalf("%s was still running after %v", what, within)
		return nil
	}
}

// awaitWithin waits for a state the fixture cannot be signalled about, so a
// bound is asserted instead of assumed.
func awaitWithin(t *testing.T, within time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v", what, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// retirementTransportClosed reports whether the pooled connection entry is no
// longer usable, which is what replacing the transport looks like.
func retirementTransportClosed(client *Client) bool {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.closed || client.sshClient == nil
}

// TestSFTPRetirementOutlivesBlockedClose pins the failed-upload arm of the
// retirement defect: a caller cancelled mid-write must leave neither its handle
// nor its subsystem behind when the peer answers the rejected write and then
// stops answering the file CLOSE. The handle and channel are only reachable
// through the subsystem, so retiring the subsystem is what releases them.
func TestSFTPRetirementOutlivesBlockedClose(t *testing.T) {
	peer, client := startRetirementPeer(t)
	peer.second.armed.Store(true)
	peer.fileClose.armed.Store(true)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.UploadFile(ctx, "/fixture", bytes.Repeat([]byte{'x'}, 65536), 0600)
	}()
	awaitEntered(t, peer.second, "the second upload chunk")
	if n := peer.accepted.Load(); n != 32768 {
		t.Fatalf("the peer accepted %d bytes before the rejected chunk, want 32768", n)
	}
	original := installedSFTP(client)
	if original == nil {
		t.Fatal("the upload ran without an installed subsystem")
	}

	cancel()
	if err := awaitResultWithin(t, 3*time.Second, "the cancelled upload", result); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled upload returned %v, want context.Canceled", err)
	}

	// The peer answers the rejected write and then holds the CLOSE. Retirement
	// must not depend on that release ever arriving.
	peer.second.releaseNow()
	awaitEntered(t, peer.fileClose, "the file CLOSE that follows the rejected write")

	awaitWithin(t, 15*time.Second, "the subsystem owning the unacknowledged CLOSE was retired", func() bool {
		return installedSFTP(client) != original
	})
	if peer.handleShut.Load() {
		t.Fatal("the peer released the file itself, so this case does not prove a retirement")
	}

	// The retirement stayed inside the subsystem: the pooled transport still
	// serves a transfer on a fresh channel.
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the pooled transport did not survive the retirement: %v", err)
	}
	if !bytes.Equal(got, peer.content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, peer.content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the subsystem that never acknowledged its CLOSE was not retired", n)
	}
}

// TestSFTPCancelledCloseIsNotSuccess pins the second half of the same arm: a
// close the peer never acknowledged is not a settled upload, so the caller is
// told the release did not happen instead of being told the transfer succeeded.
func TestSFTPCancelledCloseIsNotSuccess(t *testing.T) {
	peer, client := startRetirementPeer(t)
	peer.fileClose.armed.Store(true)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.UploadFile(ctx, "/fixture", []byte("short fixture"), 0600)
	}()
	awaitEntered(t, peer.fileClose, "the file CLOSE after a successful write")
	cancel()

	err := awaitResultWithin(t, 3*time.Second, "the upload whose CLOSE was never answered", result)
	if err == nil {
		t.Fatal("an upload reported success while the peer still held its file CLOSE unacknowledged")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the upload returned %v, want context.Canceled", err)
	}
}

// TestSFTPStallKeepsIndependentExecResult pins the shared-transport arm: an SFTP
// channel the peer stops answering is retired, and a command the same peer has
// already acknowledged on another channel still reports its exit status. One
// request's stall belongs to the channel that carries it.
func TestSFTPStallKeepsIndependentExecResult(t *testing.T) {
	peer, client := startRetirementPeer(t)
	peer.readGate.armed.Store(true)
	peer.execGate.armed.Store(true)

	readCtx, cancelRead := context.WithCancel(t.Context())
	defer cancelRead()
	readResult := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(readCtx, "/stalled.conf")
		readResult <- err
	}()
	awaitEntered(t, peer.readGate, "the stalled file read")

	execResult := make(chan error, 1)
	go func() {
		stdout, _, status, err := client.RunCommand(t.Context(), "fixture-command")
		if err == nil && (stdout != "fixture terminal output" || status != 0) {
			err = fmt.Errorf("terminal result was stdout %q, status %d", stdout, status)
		}
		execResult <- err
	}()
	awaitEntered(t, peer.execGate, "the acknowledged exec")

	// The connection answers an unrelated exchange while one SFTP request is
	// silent, so the transport is demonstrably healthy.
	wire := client.GetUnderlyingClient()
	if wire == nil {
		t.Fatal("no transport before the SFTP cancellation")
	}
	if _, _, err := wire.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("the transport did not answer a keepalive before the SFTP cancellation: %v", err)
	}

	cancelRead()
	if err := awaitResultWithin(t, 3*time.Second, "the cancelled transfer", readResult); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled transfer returned %v, want context.Canceled", err)
	}

	// Every retirement bound this package owns has expired by now. An
	// acknowledged command on another channel must still be running.
	select {
	case err := <-execResult:
		t.Fatalf("retiring a stalled SFTP channel settled an independent acknowledged command: %v", err)
	case <-time.After(2*sftpRetireBudget + 500*time.Millisecond):
	}
	if retirementTransportClosed(client) {
		t.Fatal("retiring a stalled SFTP channel retired the shared transport")
	}

	peer.execGate.releaseNow()
	if err := awaitResultWithin(t, 5*time.Second, "the independent command", execResult); err != nil {
		t.Fatalf("the independent command lost its terminal status: %v", err)
	}

	// The stall was still retired: the next transfer opens a fresh subsystem.
	peer.readGate.releaseNow()
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the pooled transport stopped serving after the stall: %v", err)
	}
	if !bytes.Equal(got, peer.content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, peer.content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the stalled channel was not retired", n)
	}
}

// TestSFTPRetirementPeerOrdinaryPath is the control for the three cases above: on
// an answering peer an upload, a download and a command keep today's bytes,
// results and single subsystem, so those cases are not passing merely because
// everything is retired or nothing is.
func TestSFTPRetirementPeerOrdinaryPath(t *testing.T) {
	peer, client := startRetirementPeer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.UploadFile(ctx, "/fixture", []byte("fixture payload\n"), 0600); err != nil {
		t.Fatalf("upload over an answering peer: %v", err)
	}
	if n := peer.accepted.Load(); n != int64(len("fixture payload\n")) {
		t.Fatalf("the peer accepted %d payload bytes, want %d", n, len("fixture payload\n"))
	}
	got, err := client.DownloadFile(ctx, "/fixture")
	if err != nil {
		t.Fatalf("download over an answering peer: %v", err)
	}
	if !bytes.Equal(got, peer.content) {
		t.Fatalf("download returned %q, want %q", got, peer.content)
	}
	stdout, _, status, err := client.RunCommand(ctx, "fixture-command")
	if err != nil {
		t.Fatalf("command over an answering peer: %v", err)
	}
	if stdout != "fixture terminal output" || status != 0 {
		t.Fatalf("command returned stdout %q, status %d", stdout, status)
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1: an answering peer needs no replacement channel", n)
	}
	if retirementTransportClosed(client) {
		t.Fatal("an answering peer's transport was closed")
	}
}
