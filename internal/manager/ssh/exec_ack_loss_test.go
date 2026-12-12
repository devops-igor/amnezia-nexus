package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// startExecFixturePeer starts an in-process SSH server and returns a connected
// client. handle decides what the peer does with each session channel; the
// connection is closed when it returns, which is how a peer that ends the
// transport in the middle of a command looks.
func startExecFixturePeer(t *testing.T, handle func(ch gossh.Channel, reqs <-chan *gossh.Request)) *gossh.Client {
	t.Helper()
	signer := fixtureSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	served := make(chan struct{})
	go func() {
		defer close(served)
		peer, err := listener.Accept()
		if err != nil {
			return
		}
		server, incoming, requests, err := gossh.NewServerConn(peer, serverConfig)
		if err != nil {
			_ = peer.Close()
			return
		}
		go gossh.DiscardRequests(requests)
		channel, ok := <-incoming
		if !ok {
			_ = server.Close()
			return
		}
		accepted, reqs, err := channel.Accept()
		if err != nil {
			_ = server.Close()
			return
		}
		handle(accepted, reqs)
		_ = accepted.Close()
		_ = server.Close()
		_ = peer.Close()
	}()

	client, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial fixture: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestExecAcknowledgementLossIsNotAnObservedFailure is the regression for a lost
// exec acknowledgement: the peer receives the exec request and the connection
// ends before it answers. The command may be running, so the caller must be told
// that the outcome is unknown rather than that the command failed. The two
// controls beside it show that an observed exit status and an explicit refusal
// stay definite answers.
func TestExecAcknowledgementLossIsNotAnObservedFailure(t *testing.T) {
	delivered := make(chan struct{})
	client := startExecFixturePeer(t, func(_ gossh.Channel, reqs <-chan *gossh.Request) {
		request, ok := <-reqs
		if !ok || request.Type != "exec" {
			return
		}
		close(delivered)
		// No reply: the transport ends after the request was delivered.
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, code, err := RunSession(ctx, client, "docker restart amnezia-dns", nil)

	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("the peer never received the exec request")
	}
	if code != -1 {
		t.Fatalf("exit code = %d, want -1 for a command that never reported a status", code)
	}
	if err == nil {
		t.Fatal("an unacknowledged exec returned no error")
	}
	if !strings.Contains(err.Error(), "outcome unknown") {
		t.Fatalf("a delivered-but-unacknowledged command reported %v, which reads as an observed failure", err)
	}
}

// TestExecExplicitRefusalIsDefinite is the control: the peer refused to run the
// command, so nothing was dispatched and the failure is certain.
func TestExecExplicitRefusalIsDefinite(t *testing.T) {
	client := startExecFixturePeer(t, func(_ gossh.Channel, reqs <-chan *gossh.Request) {
		request, ok := <-reqs
		if !ok || request.Type != "exec" {
			return
		}
		_ = request.Reply(false, nil)
		time.Sleep(50 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _, err := RunSession(ctx, client, "docker restart amnezia-dns", nil)

	if err == nil {
		t.Fatal("a refused exec returned no error")
	}
	if strings.Contains(err.Error(), "outcome unknown") {
		t.Fatalf("an explicit refusal was reported as an unknown outcome: %v", err)
	}
}

// TestExecObservedExitIsDefinite is the control for the other direction: a
// command that ran and exited 7 is a settled failure, not an unknown one.
func TestExecObservedExitIsDefinite(t *testing.T) {
	client := startExecFixturePeer(t, func(ch gossh.Channel, reqs <-chan *gossh.Request) {
		request, ok := <-reqs
		if !ok || request.Type != "exec" {
			return
		}
		if request.Reply(true, nil) != nil {
			return
		}
		_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{7}))
		time.Sleep(50 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, code, err := RunSession(ctx, client, "docker restart amnezia-dns", nil)

	if err != nil {
		t.Fatalf("a command that reported exit 7 returned error %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
}

// fixtureSigner returns the host key the in-process peers present.
func fixtureSigner(t *testing.T) gossh.Signer {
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

// isClosedForTest reports whether the pooled client retired its connection.
func (c *Client) isClosedForTest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed && c.sshClient == nil
}
