package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// ownershipReadGate blocks the peer's READ until the test releases it, so a
// caller can be cancelled while it genuinely owns an open handle.
type ownershipReadGate struct {
	entered, resume, closed chan struct{}
	enterOnce, resumeOnce   sync.Once
	closeOnce               sync.Once
}

func (g *ownershipReadGate) Fileread(*sftp.Request) (io.ReaderAt, error) { return g, nil }

func (g *ownershipReadGate) ReadAt([]byte, int64) (int, error) {
	g.enterOnce.Do(func() { close(g.entered) })
	<-g.resume
	return 0, io.EOF
}

func (g *ownershipReadGate) release() { g.resumeOnce.Do(func() { close(g.resume) }) }

func (g *ownershipReadGate) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return nil
}

// TestSFTPCancelledReadTransfersHandleOwnership proves a cancelled transfer
// still releases the handle it opened. The caller stops waiting on its own
// deadline, the pooled transport keeps working, and the PEER must observe the
// CLOSE: a close that the cancelled context suppresses is a handle the server
// keeps until the whole connection is torn down, which a reused pool entry never
// does. The live control observes the same close, so the assertion separates
// "ownership moved" from "this fixture never closes anything".
func TestSFTPCancelledReadTransfersHandleOwnership(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "live-control"
		if cancel {
			name = "cancelled-after-open"
		}
		t.Run(name, func(t *testing.T) {
			local, peer := net.Pipe()
			gate := &ownershipReadGate{entered: make(chan struct{}), resume: make(chan struct{}), closed: make(chan struct{})}
			handlers := sftp.InMemHandler()
			handlers.FileGet = gate
			server := sftp.NewRequestServer(peer, handlers)
			served := make(chan struct{})
			go func() { defer close(served); _ = server.Serve() }()
			defer func() { gate.release(); _ = local.Close(); _ = peer.Close(); <-served }()

			client, err := sftp.NewClientPipe(local, local)
			if err != nil {
				t.Fatalf("open sftp client: %v", err)
			}
			ctx, cancelCall := context.WithCancel(context.Background())
			defer cancelCall()

			result := make(chan error, 1)
			go func() {
				_, err := SFTPDownload(ctx, client, "/fixture.conf")
				result <- err
			}()

			select {
			case <-gate.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("the peer never received the READ")
			}
			if cancel {
				cancelCall()
			} else {
				gate.release()
			}

			var got error
			select {
			case got = <-result:
			case <-time.After(2 * time.Second):
				t.Fatal("the transfer did not return")
			}
			if cancel && !errors.Is(got, context.Canceled) {
				t.Fatalf("cancelled transfer returned %v, want context.Canceled", got)
			}
			if !cancel && got != nil {
				t.Fatalf("live transfer returned %v", got)
			}

			// The peer finishes the READ it was holding; the retired owner must
			// then close the handle while the transport stays usable.
			gate.release()
			if _, err := client.Getwd(); err != nil {
				t.Fatalf("the transport did not survive the cancelled READ: %v", err)
			}
			select {
			case <-gate.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("the peer never observed CLOSE for a handle the transfer had already opened")
			}
		})
	}
}

// TestSFTPLateSubsystemTransfersOwnership proves a subsystem whose
// initialization completes after the caller stopped waiting is closed rather
// than abandoned: it was never installed in the client, so nothing else would
// ever release it while the pooled transport stays alive.
func TestSFTPLateSubsystemTransfersOwnership(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "live-control"
		if cancel {
			name = "cancelled-before-reply"
		}
		t.Run(name, func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("generate host key: %v", err)
			}
			signer, err := gossh.NewSignerFromKey(key)
			if err != nil {
				t.Fatalf("sign host key: %v", err)
			}
			serverConfig := &gossh.ServerConfig{NoClientAuth: true}
			serverConfig.AddHostKey(signer)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer listener.Close()

			requested := make(chan struct{})
			served := make(chan struct{})
			closed := make(chan struct{})
			resume := make(chan struct{})
			stop := make(chan struct{})
			go func() {
				defer close(served)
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
				select {
				case <-resume:
				case <-stop:
					return
				}
				if request.Reply(true, nil) != nil {
					return
				}
				subsystem := sftp.NewRequestServer(accepted, sftp.InMemHandler())
				_ = subsystem.Serve()
				_ = subsystem.Close()
				close(closed)
				<-stop
			}()

			wire, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
				User:            "fixture",
				HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
				Timeout:         2 * time.Second,
			})
			if err != nil {
				close(stop)
				t.Fatalf("dial fixture: %v", err)
			}
			defer func() { close(stop); _ = wire.Close(); <-served }()

			client := &Client{sshClient: wire}
			ctx, cancelCall := context.WithCancel(context.Background())
			defer cancelCall()

			type outcome struct {
				client *sftp.Client
				err    error
			}
			result := make(chan outcome, 1)
			go func() {
				sftpClient, err := client.getSFTP(ctx)
				result <- outcome{client: sftpClient, err: err}
			}()

			select {
			case <-requested:
			case <-time.After(2 * time.Second):
				t.Fatal("the peer never received the subsystem request")
			}
			if cancel {
				// The caller stops waiting before the peer answers.
				cancelCall()
			} else {
				close(resume)
			}

			var got outcome
			select {
			case got = <-result:
			case <-time.After(2 * time.Second):
				t.Fatal("getSFTP did not return")
			}
			if cancel {
				if !errors.Is(got.err, context.Canceled) {
					t.Fatalf("cancelled initialization returned %+v, want context.Canceled", got)
				}
				// The subsystem now finishes initialising after its caller left.
				close(resume)
			} else {
				if got.err != nil || got.client == nil {
					t.Fatalf("live initialization returned %+v", got)
				}
				go func() { _ = got.client.Close() }()
			}

			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("the subsystem completed after cancellation and was neither adopted nor closed")
			}
		})
	}
}
