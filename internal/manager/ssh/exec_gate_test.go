package ssh

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func waitGateRetired(t *testing.T, gate *SessionGate, want bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for gate.Retired() != want {
		if time.Now().After(deadline) {
			t.Fatalf("gate Retired=%v, want %v", gate.Retired(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitGateTokenFree(t *testing.T, gate *SessionGate) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(gate.tokens) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("gate token was not returned")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func closeOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

func TestTerminalStatusObservedClassification(t *testing.T) {
	if !terminalStatusObserved(nil) {
		t.Fatal("nil Wait result was not a reported terminal status")
	}
	if !terminalStatusObserved(&gossh.ExitError{}) {
		t.Fatal("ExitError was not a reported terminal status")
	}
	if terminalStatusObserved(&gossh.ExitMissingError{}) {
		t.Fatal("ExitMissingError was treated as a reported terminal status")
	}
	if terminalStatusObserved(errors.New("transport failure")) {
		t.Fatal("generic Wait error was treated as a reported terminal status")
	}
}

func TestSessionGateLateOpenRefusalReturnsToken(t *testing.T) {
	peer, client := startGateTestPeer(t)
	gate := NewSessionGate(1)
	openGate := make(chan struct{})
	closeOpen := closeOnce(openGate)
	t.Cleanup(closeOpen)
	peer.mu.Lock()
	peer.openGate = openGate
	peer.rejectOpen = true
	peer.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err := func() error {
		defer cancel()
		_, openErr := gate.Open(ctx, client)
		return openErr
	}()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("late open refusal error=%v, want deadline exceeded", err)
	}
	closeOpen()
	waitGateTokenFree(t, gate)
	if gate.Retired() {
		t.Fatal("explicit late channel-open refusal retired the generation")
	}
	peer.mu.Lock()
	peer.rejectOpen = false
	peer.openGate = nil
	peer.mu.Unlock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, _, code, runErr := gate.Run(ctx2, client, "after-refusal", nil); runErr != nil || code != 0 {
		t.Fatalf("second command code=%d err=%v, want released token to allow it", code, runErr)
	}
}

func TestSessionGateLateOpenAcceptedRetiresGeneration(t *testing.T) {
	peer, client := startGateTestPeer(t)
	gate := NewSessionGate(1)
	openGate := make(chan struct{})
	closeOpen := closeOnce(openGate)
	t.Cleanup(closeOpen)
	peer.mu.Lock()
	peer.openGate = openGate
	peer.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err := gate.Open(ctx, client)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled open error=%v, want deadline exceeded", err)
	}
	closeOpen()
	waitGateRetired(t, gate, true)
	if _, err := gate.Open(context.Background(), client); !errors.Is(err, ErrSessionGateRetired) {
		t.Fatalf("open after retired late-accepted session error=%v, want ErrSessionGateRetired", err)
	}
}

func TestSessionGateLateOpenUnsettledRetiresAtBound(t *testing.T) {
	peer, client := startGateTestPeer(t)
	gate := NewSessionGate(1)
	openGate := make(chan struct{})
	closeOpen := closeOnce(openGate)
	t.Cleanup(closeOpen)
	peer.mu.Lock()
	peer.openGate = openGate
	peer.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, err := gate.Open(ctx, client)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unsettled open error=%v, want deadline exceeded", err)
	}
	waitGateRetired(t, gate, true)
	closeOpen()
}

// A canceled OPEN whose reply is lost with the transport must not return the
// generation to reusable capacity. The peer here never answers OPEN with
// ACCEPT or REJECT: it drops the TCP transport, which also unblocks the queued
// OpenChannel with EOF rather than a channel-open refusal.
func TestSessionGateCanceledOpenLostWithTransportRetiresGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	signer := newExecPeerSigner(t)
	serverCfg := &gossh.ServerConfig{NoClientAuth: true}
	serverCfg.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	openSeen := make(chan struct{})
	drop := make(chan struct{})
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		peer, channels, requests, err := gossh.NewServerConn(conn, serverCfg)
		if err != nil {
			return
		}
		defer peer.Close()
		go gossh.DiscardRequests(requests)
		select {
		case next, ok := <-channels:
			if !ok || next.ChannelType() != "session" {
				return
			}
			close(openSeen)
		case <-ctx.Done():
			return
		}
		select {
		case <-drop:
		case <-ctx.Done():
		}
	}()
	client, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	gate := NewSessionGate(1)
	candidateCtx, cancelCandidate := context.WithCancel(ctx)
	defer cancelCandidate()
	result := make(chan error, 1)
	go func() {
		_, openErr := gate.Open(candidateCtx, client)
		result <- openErr
	}()
	select {
	case <-openSeen:
	case <-ctx.Done():
		t.Fatal("peer never saw the session OPEN")
	}
	cancelCandidate()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("pending OPEN error=%v, want context.Canceled", err)
	}
	close(drop)
	select {
	case <-peerDone:
	case <-ctx.Done():
		t.Fatal("peer did not drop its transport")
	}
	waitGateRetired(t, gate, true)
	if free := len(gate.tokens); free != 0 {
		t.Fatalf("canceled OPEN whose reply was lost returned %d reusable token(s), want 0", free)
	}
	if _, err := gate.Open(ctx, client); !errors.Is(err, ErrSessionGateRetired) {
		t.Fatalf("next admission after lost OPEN reply error=%v, want ErrSessionGateRetired", err)
	}
}

func TestSessionGateCloseUnusedRetiresGeneration(t *testing.T) {
	_, client := startGateTestPeer(t)
	gate := NewSessionGate(1)
	prepared, err := gate.Open(t.Context(), client)
	if err != nil {
		t.Fatalf("admission open: %v", err)
	}
	prepared.CloseUnused()
	waitGateRetired(t, gate, true)
	if _, err := gate.Open(context.Background(), client); !errors.Is(err, ErrSessionGateRetired) {
		t.Fatalf("open after CloseUnused error=%v, want ErrSessionGateRetired", err)
	}
}

func TestSessionGateRejectedExecRetiresGeneration(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.rejectExec = true
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, code, err := gate.Run(ctx, client, "refused-command", nil)
	if err == nil || code != -1 || !strings.Contains(err.Error(), "failed to start command") {
		t.Fatalf("rejected exec code=%d err=%v", code, err)
	}
	waitGateRetired(t, gate, true)
}

func TestSessionGateCanceledWaitWithoutTerminalStatusRetires(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.cap = 1
	peer.mu.Unlock()
	release := make(chan struct{})
	closeRelease := closeOnce(release)
	t.Cleanup(closeRelease)
	peer.hold("hold", release)
	gate := NewSessionGate(1)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, _, _, err := gate.Run(ctx, client, "hold-command", nil)
		result <- err
	}()
	select {
	case <-peer.seen:
	case <-time.After(2 * time.Second):
		t.Fatal("held command not observed")
	}
	cancel()
	if err := <-result; !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("canceled wait error=%v, want unknown outcome", err)
	}
	waitGateRetired(t, gate, true)
	closeRelease()
}

func TestSessionGateCompletionWithoutExitStatusRetires(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.omitExit = true
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _, err := gate.Run(ctx, client, "no-exit-status", nil)
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("missing exit-status error=%v, want unknown outcome", err)
	}
	waitGateRetired(t, gate, true)
}

func TestSessionGateCanceledStartLateRefusalRetiresGeneration(t *testing.T) {
	peer, client := startGateTestPeer(t)
	execHold := make(chan struct{})
	closeHold := closeOnce(execHold)
	t.Cleanup(closeHold)
	peer.mu.Lock()
	peer.execHold = execHold
	peer.rejectExec = true
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, _, _, err := gate.Run(ctx, client, "late-refusal", nil)
		result <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-result; !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("canceled unacknowledged start error=%v, want unknown outcome", err)
	}
	closeHold()
	waitGateRetired(t, gate, true)
}

func TestSessionGateCanceledStartLateAcceptRetiresStartedCommand(t *testing.T) {
	peer, client := startGateTestPeer(t)
	execHold := make(chan struct{})
	closeHold := closeOnce(execHold)
	t.Cleanup(closeHold)
	peer.mu.Lock()
	peer.execHold = execHold
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, _, _, err := gate.Run(ctx, client, "late-accept", nil)
		result <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-result; !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("canceled start error=%v, want unknown outcome", err)
	}
	peer.mu.Lock()
	peer.execHold = nil
	peer.mu.Unlock()
	closeHold()
	waitGateTokenFree(t, gate)
	if gate.Retired() {
		t.Fatal("late accepted command with reported terminal status retired the generation")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, _, code, err := gate.Run(ctx2, client, "after-late-accept", nil); err != nil || code != 0 {
		t.Fatalf("reuse after confirmed late-accept retirement code=%d err=%v", code, err)
	}
}

func TestSessionGateCanceledStartNeverSettlesRetiresAtBound(t *testing.T) {
	peer, client := startGateTestPeer(t)
	execHold := make(chan struct{})
	closeHold := closeOnce(execHold)
	t.Cleanup(closeHold)
	peer.mu.Lock()
	peer.execHold = execHold
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, _, _, err := gate.Run(ctx, client, "never-acked", nil)
		result <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-result; !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("canceled unsettled start error=%v, want unknown outcome", err)
	}
	waitGateRetired(t, gate, true)
	closeHold()
}
