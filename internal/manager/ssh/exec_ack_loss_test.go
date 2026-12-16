package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// execPeer is an in-process SSH peer whose session channel is driven by the
// test, so each transport outcome shape can be produced exactly: a refusal, an
// acknowledged command with its exit status, or a connection that ends before
// either answer. Returning from the handler ends the connection, which is how a
// peer that dies in the middle of a command looks.
type execPeer struct {
	client *gossh.Client
	// execSeen counts the exec requests the peer actually received, so a test
	// can prove that a command was delivered (or never sent at all).
	execSeen atomic.Int64
	// channels counts the session channels the peer accepted.
	channels atomic.Int64
	// acked is closed once the peer has answered the exec request, which lets a
	// test cancel strictly after the command was dispatched.
	acked chan struct{}
	// stop is closed by cleanup, releasing a handler that is deliberately
	// holding a session open.
	stop chan struct{}
}

// startExecPeer starts the peer and returns it together with a connected client
// whose host key is pinned to the peer's.
func startExecPeer(t *testing.T, handle func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request)) *execPeer {
	t.Helper()
	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	peer := &execPeer{
		acked: make(chan struct{}),
		stop:  make(chan struct{}),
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

		var requested gossh.NewChannel
		select {
		case requested = <-incoming:
		case <-peer.stop:
			return
		}
		if requested == nil {
			return
		}
		channel, reqs, err := requested.Accept()
		if err != nil {
			return
		}
		peer.channels.Add(1)
		handle(peer, channel, reqs)
		_ = channel.Close()
	}()

	client, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial exec fixture: %v", err)
	}
	peer.client = client

	t.Cleanup(func() {
		close(peer.stop)
		_ = client.Close()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("exec fixture peer did not stop")
		}
	})
	return peer
}

// awaitExec reads the next request and returns it when it is the exec request,
// counting what the peer actually received.
func (p *execPeer) awaitExec(reqs <-chan *gossh.Request) *gossh.Request {
	for request := range reqs {
		if request.Type != "exec" {
			continue
		}
		p.execSeen.Add(1)
		return request
	}
	return nil
}

// holdSession keeps the session open until cleanup. It is how a peer that
// acknowledged a command and never reported a result looks, without relying on a
// sleep to keep the session alive.
func (p *execPeer) holdSession() {
	select {
	case <-p.stop:
	case <-time.After(5 * time.Second):
	}
}

func newExecPeerSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("sign host key: %v", err)
	}
	return signer
}

// TestExecObservedExitIsDefinite is the control for a settled command: the peer
// acknowledged the request, wrote both streams and reported exit 7. The status is
// the answer, the error is nil, and the streams are trimmed exactly as before.
func TestExecObservedExitIsDefinite(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil || request.Reply(true, nil) != nil {
			return
		}
		_, _ = ch.Write([]byte("  padded stdout  \n\n"))
		_, _ = ch.Stderr().Write([]byte("  padded stderr  \n"))
		_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{7}))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stdout, stderr, code, err := RunSession(ctx, peer.client, "probe", nil)

	if err != nil {
		t.Fatalf("a command that reported exit 7 returned error %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want the observed status 7", code)
	}
	if stdout != "padded stdout" || stderr != "padded stderr" {
		t.Fatalf("streams = (%q, %q), want them trimmed to (%q, %q)", stdout, stderr, "padded stdout", "padded stderr")
	}
	if peer.execSeen.Load() != 1 {
		t.Fatalf("peer received %d exec requests, want 1", peer.execSeen.Load())
	}
}

// TestExecExplicitRefusalIsDefinite is the control for a command that certainly
// did not run: the peer refused the exec request. The failure is definite, so it
// must not carry the possibly-dispatched marker.
//
// x/crypto/ssh formats that refusal as text rather than a typed error, so the
// classification depends on the message shape. This case pins it: a library
// change fails here instead of silently reclassifying a refusal as unknown.
func TestExecExplicitRefusalIsDefinite(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil {
			return
		}
		_ = request.Reply(false, nil)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, code, err := RunSession(ctx, peer.client, "probe", nil)

	if err == nil {
		t.Fatal("a refused exec returned no error")
	}
	if code != -1 {
		t.Fatalf("exit code = %d, want -1 for a command that never ran", code)
	}
	if errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("an explicit refusal carries the possibly-dispatched marker: %v", err)
	}
	if CommandOutcomeUnknown(err) {
		t.Fatalf("an explicit refusal is classified as unestablished: %v", err)
	}
	if got := err.Error(); !strings.Contains(got, "ssh: command probe failed") {
		t.Fatalf("refusal text is %q, no longer the library shape this package classifies on", got)
	}
}

// TestExecAcknowledgementLossIsUnknown is the regression for a lost exec
// acknowledgement: the peer received the request and the connection ended before
// answering it. The command may be running, so the caller is told the outcome is
// unknown rather than that the command failed.
func TestExecAcknowledgementLossIsUnknown(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		// Read the request and never answer it: returning ends the connection.
		_ = p.awaitExec(reqs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, code, err := RunSession(ctx, peer.client, "probe", nil)

	if peer.execSeen.Load() != 1 {
		t.Fatalf("peer received %d exec requests, want 1: the command was not delivered, so this case proves nothing", peer.execSeen.Load())
	}
	if code != -1 {
		t.Fatalf("exit code = %d, want -1 for a command that never reported a status", code)
	}
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("a delivered-but-unacknowledged command reported %v, which reads as an observed failure", err)
	}
	if !CommandOutcomeUnknown(err) {
		t.Fatalf("the classification predicate disagrees with the marker: %v", err)
	}
	if strings.Contains(err.Error(), "failed to start command") {
		t.Fatalf("a lost acknowledgement is reported as a refusal: %v", err)
	}
}

// TestExecExitStatusLossIsUnknown covers the other half of a lost terminal
// result: the peer acknowledged the command and the session ended without an exit
// status. The library reports that as its own missing-status error, which the
// marker must carry through.
func TestExecExitStatusLossIsUnknown(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil || request.Reply(true, nil) != nil {
			return
		}
		_, _ = ch.Write([]byte("partial output\n"))
		// No exit status: the channel ends here.
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stdout, _, code, err := RunSession(ctx, peer.client, "probe", nil)

	if code != -1 {
		t.Fatalf("exit code = %d, want -1 for a command whose status was never reported", code)
	}
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("a command with no exit status reported %v, which reads as an observed failure", err)
	}
	if stdout != "partial output" {
		t.Fatalf("stdout = %q, want the partial output the peer sent before the connection ended", stdout)
	}
	var exitMissing *gossh.ExitMissingError
	if !errors.As(err, &exitMissing) {
		t.Fatalf("the library's missing-status error is not in the chain: %v", err)
	}
}

// TestExecDeadlineKeepsTimeoutClassification holds the existing calling contract:
// a caller deadline still classifies as this package's transport timeout, and now
// also reports that no terminal result was read.
func TestExecDeadlineKeepsTimeoutClassification(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil || request.Reply(true, nil) != nil {
			return
		}
		close(p.acked)
		p.holdSession()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, _, code, err := RunSession(ctx, peer.client, "probe", nil)

	if code != -1 {
		t.Fatalf("exit code = %d, want -1", code)
	}
	if !errors.Is(err, ErrCommandTimeout) {
		t.Fatalf("a caller deadline no longer classifies as ErrCommandTimeout: %v", err)
	}
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("a deadline that ended an in-flight command carries no unknown marker: %v", err)
	}
	// The cause stays as detail: callers match ErrCommandTimeout, and the
	// deadline term itself is not in the chain, exactly as before this change.
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the deadline term joined the error chain, changing the existing classification: %v", err)
	}
}

// TestExecCancellationAfterDispatchIsUnknown cancels the caller strictly after
// the peer acknowledged the command, so the dispatch phase is settled and only
// the terminal result is missing. The caller's cancellation identity stays in the
// chain, beside the unknown marker.
func TestExecCancellationAfterDispatchIsUnknown(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil || request.Reply(true, nil) != nil {
			return
		}
		close(p.acked)
		p.holdSession()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		_, _, code, err := RunSession(ctx, peer.client, "probe", nil)
		done <- result{code: code, err: err}
	}()

	select {
	case <-peer.acked:
	case <-time.After(2 * time.Second):
		t.Fatal("the peer never acknowledged the exec request")
	}
	cancel()

	select {
	case got := <-done:
		if got.code != -1 {
			t.Fatalf("exit code = %d, want -1", got.code)
		}
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("the caller's cancellation identity left the chain: %v", got.err)
		}
		if !errors.Is(got.err, ErrCommandOutcomeUnknown) {
			t.Fatalf("a cancelled in-flight command carries no unknown marker: %v", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunSession did not return after the caller stopped waiting")
	}
}

// TestExecPreCanceledRecordsNoExecRequest is the arm that cannot be classified as
// possibly dispatched: the caller's context is already done, so no session is
// opened and no exec request is written. That is asserted from both sides — the
// peer saw nothing, and the error is the caller's own context error rather than
// this package's marker.
func TestExecPreCanceledRecordsNoExecRequest(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		p.holdSession()
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, code, err := RunSession(ctx, peer.client, "probe", nil)

	if code != -1 {
		t.Fatalf("exit code = %d, want -1", code)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the caller's context error, got %v", err)
	}
	if errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("a command that was never sent carries the possibly-dispatched marker: %v", err)
	}
	// The conservative predicate is documented to answer "unestablished" here,
	// because from its position it cannot tell a pre-dispatch cancellation from
	// an in-flight one.
	if !CommandOutcomeUnknown(err) {
		t.Fatalf("the conservative predicate no longer covers a bare caller context error: %v", err)
	}

	// A negative observation needs a window: give the transport time to do
	// something it must not do, then assert that nothing arrived.
	time.Sleep(100 * time.Millisecond)
	if got := peer.channels.Load(); got != 0 {
		t.Fatalf("peer accepted %d session channels, want 0 for a pre-cancelled caller", got)
	}
	if got := peer.execSeen.Load(); got != 0 {
		t.Fatalf("peer received %d exec requests, want 0 for a pre-cancelled caller", got)
	}
}

// TestExecCanceledBeforeAckRetiresStartedCommand cancels the caller while the
// exec request is still being written, but the peer then accepts the request:
// the command started, so the handoff must retire it (signal plus terminal
// result) instead of only closing a session it believed never ran. The canceled
// caller returns without waiting for that retirement, so the test observes the
// signal from the handoff afterwards.
func TestExecCanceledBeforeAckRetiresStartedCommand(t *testing.T) {
	accept := make(chan struct{})
	killed := make(chan struct{})
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		request := p.awaitExec(reqs)
		if request == nil {
			return
		}
		<-accept
		if request.Reply(true, nil) != nil {
			return
		}
		for next := range reqs {
			if next.Type == "signal" {
				close(killed)
				break
			}
		}
		_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{137}))
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		_, _, code, err := RunSession(ctx, peer.client, "probe", nil)
		done <- result{code: code, err: err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for peer.execSeen.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the peer never received the exec request")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	// The peer accepts the request only after the caller stopped waiting, so
	// the cleanup learns from the in-flight Start call that a command runs.
	time.Sleep(50 * time.Millisecond)
	close(accept)

	select {
	case got := <-done:
		if got.code != -1 {
			t.Fatalf("exit code = %d, want -1 for a canceled command", got.code)
		}
		if !errors.Is(got.err, context.Canceled) || !errors.Is(got.err, ErrCommandOutcomeUnknown) {
			t.Fatalf("canceled command error = %v, want the caller's cancellation and the unknown marker", got.err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("RunSession did not return after the caller was canceled")
	}
	select {
	case <-killed:
	case <-time.After(3 * time.Second):
		t.Fatal("the started command was never asked to stop by the cancelled session handoff")
	}
}

// TestExecTerminalResultIsNeverReportedAsUnknown cancels the caller while the
// command's exit status is already on its way. Which of the two facts arrives
// first is not controllable from a test, so this asserts the invariant that must
// hold in every order: a status this package read is reported with its exit code
// and no error, a command that may have been dispatched without a result carries
// the marker, and a bare caller context error is only acceptable when the peer
// saw no exec request at all. A mixed answer — a status together with the unknown
// marker, or a bare context error for a delivered command — is the failure this
// catches.
func TestExecTerminalResultIsNeverReportedAsUnknown(t *testing.T) {
	var settled, unknown, neverDispatched int
	for attempt := 0; attempt < 12; attempt++ {
		peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
			request := p.awaitExec(reqs)
			if request == nil || request.Reply(true, nil) != nil {
				return
			}
			// Delay the status by a bounded amount so the caller's cancellation
			// lands inside the command's life on some attempts rather than after
			// the call has already returned.
			time.Sleep(300 * time.Microsecond)
			_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{3}))
		})

		ctx, cancel := context.WithCancel(context.Background())
		go func(delay time.Duration) {
			time.Sleep(delay)
			cancel()
		}(time.Duration(attempt%6) * 150 * time.Microsecond)

		_, _, code, err := RunSession(ctx, peer.client, "probe", nil)
		cancel()

		switch {
		case code == 3 && err == nil:
			settled++
		case code == -1 && errors.Is(err, ErrCommandOutcomeUnknown):
			unknown++
		case code == -1 && errors.Is(err, context.Canceled) && peer.execSeen.Load() == 0:
			// The caller had already stopped waiting when this call began, so no
			// session was opened and no request was written.
			neverDispatched++
		default:
			t.Fatalf("attempt %d returned code %d with error %v: a status, the unknown marker and a bare context error must not be mixed", attempt, code, err)
		}
	}
	t.Logf("classification split: %d settled, %d unknown, %d never dispatched", settled, unknown, neverDispatched)
}
