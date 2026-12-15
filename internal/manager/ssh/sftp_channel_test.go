package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// sftpGate holds the next n exchanges the peer would answer. Arming it after a
// channel is open is how a peer that accepted the channel and then stopped
// answering one request is produced exactly, and releasing it is how that same
// peer answers late.
type sftpGate struct {
	armed   atomic.Int32
	held    atomic.Int32
	resume  chan struct{}
	release sync.Once
}

func newSFTPGate() *sftpGate {
	return &sftpGate{resume: make(chan struct{})}
}

func (g *sftpGate) hold() {
	if g == nil {
		return
	}
	for {
		n := g.armed.Load()
		if n <= 0 {
			return
		}
		if g.armed.CompareAndSwap(n, n-1) {
			break
		}
	}
	g.held.Add(1)
	<-g.resume
}

// releaseNow lets every held exchange finish; it is safe to call more than once.
func (g *sftpGate) releaseNow() {
	if g == nil {
		return
	}
	g.release.Do(func() { close(g.resume) })
}

// awaiting fails the test if the gate has not yet held count exchanges, which is
// how a case proves the peer really stopped answering the step it means.
func (g *sftpGate) awaiting(t *testing.T, count int32, what string) {
	t.Helper()
	if g == nil {
		t.Fatalf("%s: no gate to wait on", what)
	}
	deadline := time.Now().Add(5 * time.Second)
	for g.held.Load() < count {
		if time.Now().After(deadline) {
			t.Fatalf("the peer never received %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fixtureFileGet serves the fixture content for every path. Its read gate holds
// the transfer's own read, so an operation can be made to wait for an answer
// that never comes while its channel stays open.
type fixtureFileGet struct {
	content []byte
	gate    *sftpGate
}

func (f fixtureFileGet) Fileread(*sftp.Request) (io.ReaderAt, error) {
	return gatedReaderAt{inner: bytes.NewReader(f.content), gate: f.gate}, nil
}

type gatedReaderAt struct {
	inner io.ReaderAt
	gate  *sftpGate
}

func (r gatedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.gate.hold()
	return r.inner.ReadAt(p, off)
}

// fixtureFilePut is the upload side: it hands each upload a writer that counts
// the bytes the peer accepted, can reject one later chunk, and can hold the file
// CLOSE that follows.
type fixtureFilePut struct {
	inner sftp.FileWriter
	peer  *sftpFixturePeer
}

func (h fixtureFilePut) Filewrite(request *sftp.Request) (io.WriterAt, error) {
	inner, err := h.inner.Filewrite(request)
	if err != nil {
		return nil, err
	}
	return &fixturePutWriter{inner: inner, peer: h.peer}, nil
}

type fixturePutWriter struct {
	inner io.WriterAt
	peer  *sftpFixturePeer
}

func (w *fixturePutWriter) WriteAt(b []byte, off int64) (int, error) {
	if off > 0 && w.peer.failWrites.Load() > 0 {
		w.peer.writeGate.hold()
		w.peer.failWrites.Add(-1)
		return 0, errors.New("fixture storage rejected the chunk")
	}
	n, err := w.inner.WriteAt(b, off)
	w.peer.putBytes.Add(int64(n))
	return n, err
}

func (w *fixturePutWriter) Close() error {
	w.peer.closeGate.hold()
	w.peer.handleShut.Store(true)
	if closer, ok := w.inner.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// fixtureFileList holds the peer's answers to the requests an existence check
// makes: a stat (served by the lister) and, where a shape probes a reused
// channel, a realpath. Hold either and the existence check waits for an answer
// that never comes while another operation keeps using its own channel.
//
// It answers RealPath itself because the in-memory handler does not: without it a
// reuse probe is refused rather than answered, which would hide the shared-channel
// case this fixture exists to reproduce.
type fixtureFileList struct {
	inner sftp.FileLister
	gate  *sftpGate
}

func (l fixtureFileList) Filelist(request *sftp.Request) (sftp.ListerAt, error) {
	if request.Method == "Stat" || request.Method == "Lstat" {
		l.gate.hold()
	}
	return l.inner.Filelist(request)
}

func (l fixtureFileList) RealPath(requested string) (string, error) {
	l.gate.hold()
	if requested == "" || requested == "." {
		return "/", nil
	}
	return requested, nil
}

// fixtureWire is the transport connection the client writes through. Its write
// gate is how a case backpressures the next outgoing packet, which is what a
// peer that stops reading looks like from the client: the session close send
// waits for the transport write lock behind the stalled write. Unarmed, it is
// the plain connection.
type fixtureWire struct {
	net.Conn
	gate *sftpGate
}

func (w *fixtureWire) Write(b []byte) (int, error) {
	w.gate.hold()
	return w.Conn.Write(b)
}

// sftpFixturePeer is an in-process SSH peer that serves one SFTP subsystem per
// channel plus an exec channel. The handlers are shared between channels the way
// one remote filesystem is: a path written by one operation is still there when
// the next operation opens its own channel. It counts the subsystems it
// accepted, the channels it is currently serving - so a case can prove that a
// session nobody adopted was released instead of stranded - the payload bytes it
// accepted and the handles it released, and can withhold a chosen exchange
// without touching the connection.
type sftpFixturePeer struct {
	content        []byte
	handlers       sftp.Handlers
	subsystems     atomic.Int64
	activeSessions atomic.Int64
	putBytes       atomic.Int64
	handleShut     atomic.Bool
	failWrites     atomic.Int32
	withholdOpen   atomic.Bool
	openReleased   atomic.Bool
	readGate       *sftpGate
	writeGate      *sftpGate
	closeGate      *sftpGate
	statGate       *sftpGate
	execGate       *sftpGate
	wireGate       *sftpGate
	stop           chan struct{}
}

func (p *sftpFixturePeer) serve(channel gossh.Channel, requests <-chan *gossh.Request) {
	defer func() { _ = channel.Close() }()
	for request := range requests {
		switch request.Type {
		case "subsystem":
			p.subsystems.Add(1)
			if p.withholdOpen.Load() {
				// The channel is accepted and the reply never sent. Reading is how
				// the peer sees the client give up on the channel itself: the read
				// returns when the channel is closed under it.
				_, _ = channel.Read(make([]byte, 1))
				p.openReleased.Store(true)
				return
			}
			if request.Reply(true, nil) != nil {
				return
			}
			_ = sftp.NewRequestServer(channel, p.handlers).Serve()
			return
		case "exec":
			if request.Reply(true, nil) != nil {
				return
			}
			p.execGate.hold()
			_, _ = channel.Write([]byte("fixture terminal output\n"))
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			_ = request.Reply(false, nil)
		}
	}
}

// startSFTPFixturePeer starts the peer and returns it with a client connected to
// it.
func startSFTPFixturePeer(t *testing.T, content []byte) (*sftpFixturePeer, *Client) {
	t.Helper()
	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	peer := &sftpFixturePeer{
		content:   content,
		readGate:  newSFTPGate(),
		writeGate: newSFTPGate(),
		closeGate: newSFTPGate(),
		statGate:  newSFTPGate(),
		execGate:  newSFTPGate(),
		wireGate:  newSFTPGate(),
		stop:      make(chan struct{}),
	}
	handlers := sftp.InMemHandler()
	handlers.FileGet = fixtureFileGet{content: peer.content, gate: peer.readGate}
	handlers.FilePut = fixtureFilePut{inner: handlers.FilePut, peer: peer}
	handlers.FileList = fixtureFileList{inner: handlers.FileList, gate: peer.statGate}
	peer.handlers = handlers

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
			peer.activeSessions.Add(1)
			go func() {
				defer peer.activeSessions.Add(-1)
				peer.serve(channel, reqs)
			}()
		}
	}()

	// The client side is dialled here rather than through the helper dial so
	// the connection carries the write gate; everything else matches what that
	// helper does.
	rawConn, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial sftp fixture: %v", err)
	}
	if err := rawConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		_ = rawConn.Close()
		_ = listener.Close()
		t.Fatalf("bound the fixture handshake: %v", err)
	}
	clientConn := &fixtureWire{Conn: rawConn, gate: peer.wireGate}
	connection, channels, requests, err := gossh.NewClientConn(clientConn, listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
	})
	if err != nil {
		_ = rawConn.Close()
		_ = listener.Close()
		t.Fatalf("dial sftp fixture: %v", err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	wire := gossh.NewClient(connection, channels, requests)
	client := &Client{sshClient: wire}

	t.Cleanup(func() {
		peer.readGate.releaseNow()
		peer.writeGate.releaseNow()
		peer.closeGate.releaseNow()
		peer.statGate.releaseNow()
		peer.execGate.releaseNow()
		peer.wireGate.releaseNow()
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
		time.Sleep(10 * time.Millisecond)
	}
}

// awaitHeld waits up to within for the gate to hold count exchanges, and reports
// whether it did. It is used where the point of the case is the operation's
// result, not the peer's arrival: a shape that never lets the second request
// reach the peer must still fail on the result it returns.
func awaitHeld(gate *sftpGate, count int32, within time.Duration) bool {
	if gate == nil {
		return false
	}
	deadline := time.Now().Add(within)
	for gate.held.Load() < count {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// transportClosed reports whether the pooled connection entry is no longer
// usable, which is what replacing the transport looks like.
func transportClosed(client *Client) bool {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.closed || client.sshClient == nil
}

// TestSFTPChannelOrdinaryTransfer is the positive control: on an answering peer
// an upload, a download and an existence check keep today's bytes and
// classification, and each of them runs on a channel of its own.
func TestSFTPChannelOrdinaryTransfer(t *testing.T) {
	content := []byte("  leading blanks kept\ntrailing newline kept\n")
	peer, client := startSFTPFixturePeer(t, content)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.UploadFile(ctx, "/fixture.conf", []byte("fixture payload\n"), 0600); err != nil {
		t.Fatalf("upload over an answering peer: %v", err)
	}
	if n := peer.putBytes.Load(); n != int64(len("fixture payload\n")) {
		t.Fatalf("the peer accepted %d payload bytes, want %d", n, len("fixture payload\n"))
	}
	got, err := client.DownloadFile(ctx, "/fixture.conf")
	if err != nil {
		t.Fatalf("download over an answering peer: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("download returned %q, want %q", got, content)
	}
	exists, err := client.FileExists(ctx, "/fixture.conf")
	if err != nil {
		t.Fatalf("existence check over an answering peer: %v", err)
	}
	if !exists {
		t.Fatal("existence check reported the fixture path absent")
	}
	if n := peer.subsystems.Load(); n != 3 {
		t.Fatalf("subsystem requests = %d, want 3: each operation owns its own channel", n)
	}
}

// TestSFTPChannelCancelledTransferReleasesCaller proves a transfer whose peer
// withholds its answer does not hold the caller past the caller's own context,
// and that the next operation on the same client succeeds on a fresh channel.
func TestSFTPChannelCancelledTransferReleasesCaller(t *testing.T) {
	content := []byte("recovered content\n")
	peer, client := startSFTPFixturePeer(t, content)
	peer.readGate.armed.Store(1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/stalled.conf")
		result <- err
	}()
	peer.readGate.awaiting(t, 1, "the stalled read")
	cancel()

	if err := awaitResultWithin(t, 3*time.Second, "the cancelled download", result); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled download returned %v, want context.Canceled", err)
	}

	peer.readGate.releaseNow()
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the connection did not stay usable: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the cancelled transfer's channel was not replaced", n)
	}
}

// TestSFTPChannelUnsettledCloseStaysUnknownAndLocal pins the release boundary: a
// local receiver release does not settle a peer file CLOSE that is still in
// progress, so this shape does not depend on it. The cancelled upload returns in
// bounded time with an unknown outcome, the peer is still holding the CLOSE
// afterwards, and an ordinary transfer on the same client returns its exact bytes
// on its own channel while the peer holds it.
func TestSFTPChannelUnsettledCloseStaysUnknownAndLocal(t *testing.T) {
	content := []byte("independent content\n")
	peer, client := startSFTPFixturePeer(t, content)
	peer.failWrites.Store(1)
	peer.writeGate.armed.Store(1)
	peer.closeGate.armed.Store(1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.UploadFile(ctx, "/fixture.conf", bytes.Repeat([]byte{'x'}, 65536), 0600)
	}()
	peer.writeGate.awaiting(t, 1, "the second write chunk")
	if n := peer.putBytes.Load(); n != 32768 {
		t.Fatalf("the peer accepted %d bytes before the rejected chunk, want 32768", n)
	}
	cancel()

	if err := awaitResultWithin(t, 3*time.Second, "the cancelled upload", result); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled upload returned %v, want context.Canceled", err)
	}

	// The peer answers the rejected write and then holds the CLOSE, which is the
	// state the round-2 finding was about: the transfer's outcome is unknown and
	// nothing local can prove what the peer does with its handle.
	peer.writeGate.releaseNow()
	peer.closeGate.awaiting(t, 1, "the file CLOSE that follows the rejected write")
	if peer.handleShut.Load() {
		t.Fatal("the peer released the file itself, so this case does not prove an unsettled close")
	}

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/independent.conf")
	if err != nil {
		t.Fatalf("an independent transfer on the same client failed while the peer held another transfer's close: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("independent transfer returned %q, want %q", got, content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the canceled upload and the download must not share a channel", n)
	}

	peer.closeGate.releaseNow()
	awaitWithin(t, 10*time.Second, "the peer released the handle it was holding", func() bool {
		return peer.handleShut.Load()
	})
}

// TestSFTPChannelCancelledCloseIsNotSuccess pins the other half of that arm: a
// close the peer never answered is not a settled upload, so the caller is told
// the transfer did not complete instead of being told it succeeded.
func TestSFTPChannelCancelledCloseIsNotSuccess(t *testing.T) {
	peer, client := startSFTPFixturePeer(t, []byte("unused\n"))
	peer.closeGate.armed.Store(1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.UploadFile(ctx, "/fixture.conf", []byte("short fixture"), 0600)
	}()
	peer.closeGate.awaiting(t, 1, "the file CLOSE after a successful write")
	cancel()

	err := awaitResultWithin(t, 3*time.Second, "the upload whose CLOSE was never answered", result)
	if err == nil {
		t.Fatal("an upload reported success while the peer still held its file CLOSE unacknowledged")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the upload returned %v, want context.Canceled", err)
	}
}

// TestSFTPChannelCancelKeepsIndependentTransfer pins result isolation between
// concurrent operations: a download is already reading when a separate
// file-existence check begins, and only the existence check is cancelled while it
// waits. The cancelled operation must not settle the live transfer, which still
// returns its exact bytes.
func TestSFTPChannelCancelKeepsIndependentTransfer(t *testing.T) {
	content := []byte("independent bytes kept exactly\n")
	peer, client := startSFTPFixturePeer(t, content)
	peer.readGate.armed.Store(1)
	// The existence check's own exchange is withheld, whichever exchange the shape
	// uses for it: a reuse probe where one exists, a stat where none does.
	peer.statGate.armed.Store(1)

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer liveCancel()
	type transferResult struct {
		data []byte
		err  error
	}
	live := make(chan transferResult, 1)
	go func() {
		data, err := client.DownloadFile(liveCtx, "/live.conf")
		live <- transferResult{data: data, err: err}
	}()
	peer.readGate.awaiting(t, 1, "the live transfer's read")

	probeCtx, cancelProbe := context.WithCancel(context.Background())
	defer cancelProbe()
	probe := make(chan error, 1)
	go func() {
		_, err := client.FileExists(probeCtx, "/fixture.conf")
		probe <- err
	}()
	// The existence check is waiting for an answer of its own; whether it reaches
	// the peer at all is part of what this case proves.
	awaitHeld(peer.statGate, 1, 2*time.Second)

	cancelProbe()
	if err := awaitResultWithin(t, 3*time.Second, "the cancelled existence check", probe); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled existence check returned %v, want context.Canceled", err)
	}

	// The download is still waiting for its own answer. The cancelled operation
	// must not settle it: a caller's cancellation is not an outcome for another
	// operation, and the wait is longer than the abandoned-cleanup bound the
	// retired shape owned.
	select {
	case result := <-live:
		peer.readGate.releaseNow()
		t.Fatalf("cancelling one operation settled an independent live transfer: data %q, err %v", result.data, result.err)
	case <-time.After(5 * time.Second):
	}

	peer.readGate.releaseNow()
	var result transferResult
	select {
	case result = <-live:
	case <-time.After(10 * time.Second):
		t.Fatal("the live transfer never finished after its own answer was released")
	}
	if result.err != nil {
		t.Fatalf("cancelling one operation cost an independent live transfer its result: %v", result.err)
	}
	if !bytes.Equal(result.data, content) {
		t.Fatalf("live transfer returned %q, want %q", result.data, content)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the two operations must not share a channel", n)
	}
}

// TestSFTPChannelStallKeepsIndependentCommand pins the shared-transport arm: one
// request's stall belongs to the channel that carries it, so a command the same
// peer has already acknowledged on another channel still reports its exit status.
func TestSFTPChannelStallKeepsIndependentCommand(t *testing.T) {
	peer, client := startSFTPFixturePeer(t, []byte("unused\n"))
	peer.readGate.armed.Store(1)
	peer.execGate.armed.Store(1)

	readCtx, cancelRead := context.WithCancel(context.Background())
	defer cancelRead()
	readResult := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(readCtx, "/stalled.conf")
		readResult <- err
	}()
	peer.readGate.awaiting(t, 1, "the stalled file read")

	execResult := make(chan error, 1)
	go func() {
		stdout, _, status, err := client.RunCommand(t.Context(), "fixture-command")
		if err == nil && (stdout != "fixture terminal output" || status != 0) {
			err = fmt.Errorf("terminal result was stdout %q, status %d", stdout, status)
		}
		execResult <- err
	}()
	peer.execGate.awaiting(t, 1, "the acknowledged exec")

	cancelRead()
	if err := awaitResultWithin(t, 3*time.Second, "the cancelled transfer", readResult); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled transfer returned %v, want context.Canceled", err)
	}

	// Every teardown bound this package owns has expired by now (the bound is a
	// few seconds), so an acknowledged command on another channel must still be
	// running.
	select {
	case err := <-execResult:
		t.Fatalf("closing one operation's SFTP channel settled an independent acknowledged command: %v", err)
	case <-time.After(7 * time.Second):
	}
	if transportClosed(client) {
		t.Fatal("closing one operation's SFTP channel retired the shared transport")
	}

	peer.execGate.releaseNow()
	if err := awaitResultWithin(t, 10*time.Second, "the independent command", execResult); err != nil {
		t.Fatalf("the independent command lost its terminal status: %v", err)
	}

	peer.readGate.releaseNow()
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/healthy.conf"); err != nil {
		t.Fatalf("the shared transport stopped serving after one channel stalled: %v", err)
	}
}

// TestSFTPChannelWithheldOpenReleasesCaller proves the subsystem open is bounded
// too, and released by the owner of the channel rather than by ending the
// connection: the peer accepts the channel and never answers the subsystem
// request, so the caller returns at its own deadline and the channel is closed
// under the peer while the transport keeps serving.
func TestSFTPChannelWithheldOpenReleasesCaller(t *testing.T) {
	peer, client := startSFTPFixturePeer(t, []byte("unused\n"))
	peer.withholdOpen.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/unbound.conf")
		result <- err
	}()
	if err := awaitResultWithin(t, 5*time.Second, "the transfer whose subsystem open was withheld", result); err == nil {
		t.Fatal("an unfinished subsystem open returned no error")
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1", n)
	}

	awaitWithin(t, 10*time.Second, "the channel the peer never answered on was closed", func() bool {
		return peer.openReleased.Load()
	})
	if transportClosed(client) {
		t.Fatal("an unfinished subsystem open retired the shared transport")
	}

	peer.withholdOpen.Store(false)
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	if _, err := client.DownloadFile(liveCtx, "/unbound.conf"); err != nil {
		t.Fatalf("the shared transport stopped serving after an unfinished open: %v", err)
	}
	if n := peer.subsystems.Load(); n != 2 {
		t.Fatalf("subsystem requests = %d, want 2: the withheld channel was not replaced", n)
	}
}

// TestSFTPChannelCloseWriteBoundedByCaller proves the release of an operation's
// channel is inside the caller's bound, including the step that writes on the
// shared transport. The peer stops reading the client's socket, so the session
// close send waits behind that write; the caller must still return at its own
// cancellation instead of waiting for the socket, and the transport must keep
// serving afterwards.
func TestSFTPChannelCloseWriteBoundedByCaller(t *testing.T) {
	content := []byte("bounded close content\n")
	peer, client := startSFTPFixturePeer(t, content)
	peer.readGate.armed.Store(1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.DownloadFile(ctx, "/stalled.conf")
		result <- err
	}()
	peer.readGate.awaiting(t, 1, "the stalled read")

	// From here every byte the client sends waits in the socket, which is what a
	// peer that stopped reading causes. The next one is this operation's close.
	peer.wireGate.armed.Store(1)
	cancel()
	peer.wireGate.awaiting(t, 1, "the stalled session-close write")

	if err := awaitResultWithin(t, 2*time.Second, "the cancelled download whose close write is stalled", result); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled download returned %v, want context.Canceled", err)
	}
	if transportClosed(client) {
		t.Fatal("bounded the caller by retiring the shared transport")
	}

	peer.wireGate.releaseNow()
	peer.readGate.releaseNow()
	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("the transport stopped serving after a stalled close write: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fresh transfer returned %q, want %q", got, content)
	}
}

// openHandoffBarrier is a caller context that samples itself once, after the
// subsystem open completed, and holds there. That is the window this case needs:
// the open has succeeded, and the caller has not yet returned.
type openHandoffBarrier struct {
	context.Context
	sampled atomic.Bool
	entered chan struct{}
	resume  chan struct{}
}

func (b *openHandoffBarrier) Err() error {
	value := b.Context.Err()
	if value == nil && b.sampled.CompareAndSwap(false, true) {
		close(b.entered)
		<-b.resume
	}
	return value
}

// TestSFTPChannelCompletedOpenHandsOffOrReleases proves a session is never
// published after its only consumer left: a completed open is delivered only to
// a caller that is still waiting for it, and otherwise the opener releases the
// session it opened, so a cancelled operation cannot leave a live session nobody
// owns and cannot deny a later unrelated command.
func TestSFTPChannelCompletedOpenHandsOffOrReleases(t *testing.T) {
	content := []byte("independent content\n")
	peer, client := startSFTPFixturePeer(t, content)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	barrier := &openHandoffBarrier{Context: ctx, entered: make(chan struct{}), resume: make(chan struct{})}
	result := make(chan error, 1)
	go func() {
		channel, err := client.getSFTP(barrier)
		if channel != nil {
			channel.close(barrier)
		}
		result <- err
	}()

	select {
	case <-barrier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the subsystem open never completed")
	}
	if n := peer.subsystems.Load(); n != 1 {
		t.Fatalf("subsystem requests = %d, want 1: the case needs a completed open", n)
	}
	cancel()
	if err := awaitResultWithin(t, 5*time.Second, "the cancelled open", result); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled open returned %v, want context.Canceled", err)
	}
	close(barrier.resume)

	awaitWithin(t, 5*time.Second, "the session nobody adopted to be released", func() bool {
		return peer.activeSessions.Load() == 0
	})
	if transportClosed(client) {
		t.Fatal("released the abandoned session by retiring the shared transport")
	}

	liveCtx, liveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer liveCancel()
	got, err := client.DownloadFile(liveCtx, "/healthy.conf")
	if err != nil {
		t.Fatalf("an unrelated transfer on the same transport failed: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("unrelated transfer returned %q, want %q", got, content)
	}
}
