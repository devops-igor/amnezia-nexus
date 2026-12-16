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

type gateTestPeer struct {
	mu          sync.Mutex
	cap         int
	active      int
	maxActive   int
	refused     int
	rejectNext  int
	holdCommand string
	holdRelease chan struct{}
	seen        chan string
	openGate    chan struct{}
	rejectOpen  bool
	execHold    chan struct{}
	rejectExec  bool
	omitExit    bool
}

func startGateTestPeer(t *testing.T) (*gateTestPeer, *gossh.Client) {
	t.Helper()
	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	peer := &gateTestPeer{seen: make(chan string, 16)}
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		serverConn, channels, requests, err := gossh.NewServerConn(conn, serverConfig)
		if err != nil {
			return
		}
		defer serverConn.Close()
		go gossh.DiscardRequests(requests)
		var sessions sync.WaitGroup
		for next := range channels {
			if next.ChannelType() != "session" {
				_ = next.Reject(gossh.UnknownChannelType, "session only")
				continue
			}
			peer.mu.Lock()
			openGate := peer.openGate
			rejectOpen := peer.rejectOpen
			peer.mu.Unlock()
			if openGate != nil {
				<-openGate
			}
			if rejectOpen {
				peer.mu.Lock()
				peer.refused++
				peer.mu.Unlock()
				_ = next.Reject(gossh.Prohibited, "capacity")
				continue
			}
			if !peer.admit() {
				_ = next.Reject(gossh.Prohibited, "capacity")
				continue
			}
			sessions.Add(1)
			go func(next gossh.NewChannel) {
				defer sessions.Done()
				peer.serveSession(next)
			}(next)
		}
		sessions.Wait()
	}()
	client, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("gate peer did not stop")
		}
	})
	return peer, client
}

func (p *gateTestPeer) admit() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rejectNext > 0 {
		p.rejectNext--
		p.refused++
		return false
	}
	if p.cap > 0 && p.active >= p.cap {
		p.refused++
		return false
	}
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	return true
}

func (p *gateTestPeer) release() {
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
}

func (p *gateTestPeer) stats() (active, maxActive, refused int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, p.maxActive, p.refused
}

func (p *gateTestPeer) serveSession(next gossh.NewChannel) {
	release := sync.OnceFunc(p.release)
	defer release()
	channel, requests, err := next.Accept()
	if err != nil {
		return
	}
	defer func() { _ = channel.Close() }()
	for request := range requests {
		if request.Type != "exec" {
			_ = request.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if gossh.Unmarshal(request.Payload, &payload) != nil {
			return
		}
		p.mu.Lock()
		execHold := p.execHold
		rejectExec := p.rejectExec
		p.mu.Unlock()
		if execHold != nil {
			<-execHold
		}
		if rejectExec {
			_ = request.Reply(false, nil)
			return
		}
		if request.Reply(true, nil) != nil {
			return
		}
		select {
		case p.seen <- payload.Command:
		default:
		}
		p.mu.Lock()
		hold := p.holdCommand
		releaseHold := p.holdRelease
		omitExit := p.omitExit
		p.mu.Unlock()
		if hold != "" && strings.Contains(payload.Command, hold) {
			<-releaseHold
		}
		_, _ = channel.Write([]byte("ok"))
		if !omitExit {
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
		}
		// A conforming peer frees its session slot before it reports the
		// terminal channel close, so a client that observes the close also
		// observes the freed capacity.
		release()
		return
	}
}

func (p *gateTestPeer) hold(command string, release chan struct{}) {
	p.mu.Lock()
	p.holdCommand = command
	p.holdRelease = release
	p.mu.Unlock()
}

func TestNewSessionGateNilClientAndCanceledContext(t *testing.T) {
	gate := NewSessionGate(0)
	if _, _, _, err := gate.Run(context.Background(), nil, "probe", nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("nil client error = %v, want ErrNotConnected", err)
	}
	peer, client := startGateTestPeer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := gate.Run(ctx, client, "probe", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}
	if active, maxActive, _ := peer.stats(); active != 0 || maxActive != 0 {
		t.Fatalf("canceled call opened a session: active=%d max=%d", active, maxActive)
	}
	var nilGate *SessionGate
	if _, _, _, err := nilGate.Run(context.Background(), nil, "probe", nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("nil gate nil client error = %v", err)
	}
}

func TestSessionGateBoundsSimultaneousSessions(t *testing.T) {
	peer, client := startGateTestPeer(t)
	release := make(chan struct{})
	peer.hold("hold", release)
	gate := NewSessionGate(1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type runResult struct {
		code int
		err  error
	}
	results := make(chan runResult, 2)
	go func() {
		_, _, code, err := gate.Run(ctx, client, "hold-command", nil)
		results <- runResult{code: code, err: err}
	}()
	select {
	case command := <-peer.seen:
		if !strings.Contains(command, "hold") {
			t.Fatalf("first command = %q", command)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held session command did not arrive")
	}
	if active, maxActive, refused := peer.stats(); active != 1 || maxActive != 1 || refused != 0 {
		t.Fatalf("held session stats active=%d max=%d refused=%d", active, maxActive, refused)
	}
	go func() {
		_, _, code, err := gate.Run(ctx, client, "plain-command", nil)
		results <- runResult{code: code, err: err}
	}()
	time.Sleep(100 * time.Millisecond)
	if active, maxActive, refused := peer.stats(); active != 1 || maxActive != 1 || refused != 0 {
		t.Fatalf("queued session overlapped the held one: active=%d max=%d refused=%d", active, maxActive, refused)
	}
	close(release)
	for range 2 {
		select {
		case res := <-results:
			if res.err != nil || res.code != 0 {
				t.Fatalf("gated command result code=%d err=%v", res.code, res.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("gated command did not finish")
		}
	}
	if active, maxActive, refused := peer.stats(); active != 0 || maxActive != 1 || refused != 0 {
		t.Fatalf("final session stats active=%d max=%d refused=%d", active, maxActive, refused)
	}
}

func TestSessionGateClassifiesCapacityRefusalAndReleases(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.rejectNext = 1
	peer.mu.Unlock()
	gate := NewSessionGate(1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, _, err := gate.Run(ctx, client, "probe", nil); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("refused session error = %v, want ErrSessionUnavailable", err)
	}
	if active, _, refused := peer.stats(); active != 0 || refused != 1 {
		t.Fatalf("refusal stats active=%d refused=%d, want token released", active, refused)
	}
	_, _, code, err := gate.Run(ctx, client, "probe", nil)
	if err != nil || code != 0 {
		t.Fatalf("session after capacity refusal code=%d err=%v, want the released token to allow it", code, err)
	}
}

// A started session that the caller cancels keeps the gate slot until the peer
// retires it: with a capacity-one peer whose cleanup is delayed, the healthy
// continuation on the same connection waits for that retirement and then runs
// instead of being refused during the cleanup window.
func TestSessionGateCanceledStartedSessionKeepsSlotUntilPeerRetires(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.cap = 1
	peer.mu.Unlock()
	release := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	t.Cleanup(finish)
	peer.hold("hold", release)
	gate := NewSessionGate(1)
	scan, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()

	first, cancel := context.WithCancel(scan)
	defer cancel()
	settled := make(chan error, 1)
	go func() {
		_, _, _, err := gate.Run(first, client, "hold-command", nil)
		settled <- err
	}()
	select {
	case command := <-peer.seen:
		if !strings.Contains(command, "hold") {
			t.Fatalf("first command = %q", command)
		}
	case <-scan.Done():
		t.Fatal(scan.Err())
	}
	cancel()
	// The peer is delayed in its own cleanup: it has the cancel signal and the
	// channel close, but keeps its sole session slot for a while.
	time.Sleep(150 * time.Millisecond)
	if active, maxActive, refused := peer.stats(); active != 1 || maxActive != 1 || refused != 0 {
		t.Fatalf("during delayed peer cleanup active=%d max=%d refused=%d, want the held session and no refusal",
			active, maxActive, refused)
	}
	// The healthy continuation is issued on the same connection while the
	// peer still holds the slot; it must wait for the retirement and succeed.
	go func() {
		time.Sleep(200 * time.Millisecond)
		finish()
	}()
	stdout, _, code, err := gate.Run(scan, client, "healthy", nil)
	if err != nil || code != 0 || stdout != "ok" {
		t.Fatalf("healthy continuation after delayed peer cleanup: stdout=%q code=%d err=%v", stdout, code, err)
	}
	if err := <-settled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled first session error = %v, want context.Canceled", err)
	}
	if active, maxActive, refused := peer.stats(); active != 0 || maxActive != 1 || refused != 0 {
		t.Fatalf("final stats active=%d max=%d refused=%d, want one live session at a time and no refusal",
			active, maxActive, refused)
	}
}

// Capacity the gate does not own still refuses immediately: no abandoned
// session is pending cleanup, so the refusal is reported locally without
// waiting for a retirement that will never come.
func TestSessionGateCapacityRefusalStaysImmediateWithoutPendingRetirement(t *testing.T) {
	peer, client := startGateTestPeer(t)
	peer.mu.Lock()
	peer.cap = 1
	peer.mu.Unlock()
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	peer.hold("external", release)
	occupier, err := client.NewSession()
	if err != nil {
		t.Fatalf("open occupying session: %v", err)
	}
	t.Cleanup(func() { _ = occupier.Close() })
	started := make(chan error, 1)
	go func() { started <- occupier.Start("external-command") }()
	select {
	case <-peer.seen:
	case <-time.After(2 * time.Second):
		t.Fatal("occupying session command did not arrive")
	}
	if err := <-started; err != nil {
		t.Fatalf("start occupying session: %v", err)
	}
	gate := NewSessionGate(1)
	begin := time.Now()
	_, _, _, err = gate.Run(t.Context(), client, "probe", nil)
	elapsed := time.Since(begin)
	if !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("gate open against a full peer = %v, want ErrSessionUnavailable", err)
	}
	if elapsed > time.Second {
		t.Fatalf("capacity refusal took %s, want immediate local refusal", elapsed)
	}
	if active, _, refused := peer.stats(); active != 1 || refused != 1 {
		t.Fatalf("refusal stats active=%d refused=%d, want the occupier held and one refusal", active, refused)
	}
}
