package ssh

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

// The client methods are what the mutating handlers actually call, not
// RunSession. These cases replay the three transport answers of
// exec_ack_loss_test.go through Client.RunSudoCommand and
// Client.UploadSudoFile, because both wrap the session result and only the
// marker surviving that wrapping lets a caller tell an unread outcome from an
// observed failure.

// testClientOverPeer wraps the fixture peer in this package's Client, with root
// privileges so an upload's privileged steps go through RunCommand.
func testClientOverPeer(peer *execPeer) *Client {
	return &Client{sshClient: peer.client, isRoot: true}
}

// TestClientRunSudoCommandAcknowledgementLossIsUnknown is the reboot site's
// transport half: the method the handler calls reports a delivered-but-unread
// command with this package's unknown marker.
func TestClientRunSudoCommandAcknowledgementLossIsUnknown(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		// Read the request and never answer it: returning ends the session.
		_ = p.awaitExec(reqs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, code, err := testClientOverPeer(peer).RunSudoCommand(ctx, "nohup reboot > /dev/null 2>&1 &")

	if peer.execSeen.Load() != 1 {
		t.Fatalf("peer received %d exec requests, want 1: the command was not delivered, so this case proves nothing", peer.execSeen.Load())
	}
	if code != -1 {
		t.Fatalf("exit code = %d, want -1 for a command that never reported a status", code)
	}
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("a delivered-but-unacknowledged command reached the caller as %v, which reads as an observed failure", err)
	}
}

// TestClientRunSudoCommandObservedAnswersAreSettled is the pair for the case
// above: a refusal and an observed exit status keep the answers they always had,
// so the marker above cannot be reached by any failure whatsoever.
func TestClientRunSudoCommandObservedAnswersAreSettled(t *testing.T) {
	t.Run("refusal", func(t *testing.T) {
		peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
			request := p.awaitExec(reqs)
			if request == nil {
				return
			}
			_ = request.Reply(false, nil)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, code, err := testClientOverPeer(peer).RunSudoCommand(ctx, "nohup reboot > /dev/null 2>&1 &")

		if err == nil {
			t.Fatal("a refused command reached the caller as success")
		}
		if errors.Is(err, ErrCommandOutcomeUnknown) {
			t.Fatalf("a refused command carries the unknown marker: %v", err)
		}
		if code != -1 {
			t.Fatalf("exit code = %d, want -1 for a command that never ran", code)
		}
	})

	t.Run("observed exit 7", func(t *testing.T) {
		peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
			request := p.awaitExec(reqs)
			if request == nil || request.Reply(true, nil) != nil {
				return
			}
			_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{7}))
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, code, err := testClientOverPeer(peer).RunSudoCommand(ctx, "nohup reboot > /dev/null 2>&1 &")

		if err != nil {
			t.Fatalf("a command that reported exit 7 returned error %v", err)
		}
		if code != 7 {
			t.Fatalf("exit code = %d, want the observed status 7", code)
		}
	})
}

// uploadReply is the answer a step peer gives to one exec request.
type uploadReply int

const (
	// uploadAck acknowledges the command with a zero exit status.
	uploadAck uploadReply = iota
	// uploadDrop acknowledges nothing and ends the connection: the command may
	// have been delivered and the caller never learns its result.
	uploadDrop
	// uploadExit7 reports an observed nonzero exit status.
	uploadExit7
	// uploadRefuse refuses the exec request, so the command certainly did not run.
	uploadRefuse
)

// uploadStepPeer serves every command of one UploadSudoFile attempt over a
// single connection, so a test can let all steps but one answer normally and
// choose the answer of the step under test. It executes nothing: only the
// protocol is replayed.
type uploadStepPeer struct {
	client *gossh.Client
	answer func(index int, command string) uploadReply
	mu     sync.Mutex
	seen   []string
	stop   chan struct{}
}

// commands returns the exec commands the peer actually received, in order.
func (p *uploadStepPeer) commands() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

// awaitRequest reads requests until it finds the exec request or the subsystem
// request the upload's byte step opens, returning which it is and the command
// line the client sent for an exec.
func (p *uploadStepPeer) awaitRequest(reqs <-chan *gossh.Request) (request *gossh.Request, subsystem bool, command string, ok bool) {
	for request := range reqs {
		switch request.Type {
		case "exec":
			var payload struct{ Command string }
			if err := gossh.Unmarshal(request.Payload, &payload); err != nil {
				return nil, false, "", false
			}
			return request, false, payload.Command, true
		case "subsystem":
			return request, true, "", true
		}
	}
	return nil, false, "", false
}

// startUploadStepPeer starts the peer and returns it with a connected client.
func startUploadStepPeer(t *testing.T, answer func(index int, command string) uploadReply) *uploadStepPeer {
	t.Helper()
	signer := newExecPeerSigner(t)
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	peer := &uploadStepPeer{answer: answer, stop: make(chan struct{})}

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

		for index := 0; ; {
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
			request, subsystem, command, ok := peer.awaitRequest(reqs)
			if !ok {
				_ = channel.Close()
				continue
			}
			if subsystem {
				// The upload's byte step opens its own SFTP subsystem, so the peer
				// serves an in-memory file system for it rather than a scripted
				// command answer. The upload stays on the real transport path; this
				// channel does not consume a scripted command index.
				if request.Reply(true, nil) != nil {
					_ = channel.Close()
					continue
				}
				_ = sftp.NewRequestServer(channel, sftp.InMemHandler()).Serve()
				continue
			}
			peer.mu.Lock()
			peer.seen = append(peer.seen, command)
			peer.mu.Unlock()

			switch peer.answer(index, command) {
			case uploadDrop:
				// Withhold every answer and end the connection: this is how a
				// peer that received the request and never reported a result
				// looks.
				return
			case uploadRefuse:
				_ = request.Reply(false, nil)
			case uploadExit7:
				if request.Reply(true, nil) == nil {
					_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{7}))
				}
			default:
				if request.Reply(true, nil) == nil {
					_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{}))
				}
			}
			// The session is only complete for the client once the channel ends;
			// the exit status above is queued on the same connection first.
			_ = channel.Close()
			index++
		}
	}()

	client, err := gossh.Dial("tcp4", listener.Addr().String(), &gossh.ClientConfig{
		User:            "fixture",
		HostKeyCallback: gossh.FixedHostKey(signer.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("dial upload fixture: %v", err)
	}
	peer.client = client

	t.Cleanup(func() {
		close(peer.stop)
		_ = client.Close()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
			t.Error("upload fixture peer did not stop")
		}
	})
	return peer
}

// uploadStepClient wires the peer into this package's Client. The peer serves
// both the scripted exec answers and the in-memory SFTP subsystem the upload's
// byte step opens, so nothing about the upload path is stubbed.
func uploadStepClient(t *testing.T, peer *uploadStepPeer) *Client {
	t.Helper()
	return &Client{sshClient: peer.client, isRoot: true}
}

// TestUploadSudoFileOutcomeBoundaryIsTheReplaceStep is the raw-save site's
// boundary proof: the upload reports an unread command at every step, but only a
// lost reply for the move into place can mean the destination was replaced. A
// lost reply for the staging directory, the staging file or the destination
// directory is a definite failure — the destination was provably not written,
// and the deferred cleanup removes staging rather than promoting it.
//
// The peer records the commands it received, so "the move never ran" is asserted
// from the wire rather than inferred from the error text.
func TestUploadSudoFileOutcomeBoundaryIsTheReplaceStep(t *testing.T) {
	const target = "/opt/amnezia-probe/settings.conf"

	for _, tc := range []struct {
		name               string
		dropAt             int
		wantStep           string
		wantReplaceUnknown bool
		wantCommands       int
	}{
		{
			name:               "staging directory",
			dropAt:             0,
			wantStep:           "failed to create secure staging directory",
			wantReplaceUnknown: false,
			wantCommands:       1,
		},
		{
			name:               "staging file",
			dropAt:             1,
			wantStep:           "failed to pre-create secure staging file",
			wantReplaceUnknown: false,
			wantCommands:       2,
		},
		{
			name:               "destination directory",
			dropAt:             2,
			wantStep:           "failed to create target directory",
			wantReplaceUnknown: false,
			wantCommands:       3,
		},
		{
			name:               "destination move",
			dropAt:             3,
			wantStep:           "failed to move file to",
			wantReplaceUnknown: true,
			wantCommands:       4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startUploadStepPeer(t, func(index int, _ string) uploadReply {
				if index == tc.dropAt {
					return uploadDrop
				}
				return uploadAck
			})
			client := uploadStepClient(t, peer)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := client.UploadSudoFile(ctx, target, []byte("candidate"), 0600)

			if err == nil {
				t.Fatal("an upload whose acknowledgement was lost returned no error")
			}
			commands := peer.commands()
			if len(commands) != tc.wantCommands {
				t.Fatalf("peer received %d commands %v, want %d: the step under test was not the one reached", len(commands), commands, tc.wantCommands)
			}
			moved := false
			for _, command := range commands {
				if strings.HasPrefix(strings.TrimSpace(command), "mv ") {
					moved = true
				}
				if !tc.wantReplaceUnknown && strings.Contains(command, target) {
					t.Fatalf("a step before the move named the destination %s, so the destination could change: %q", target, command)
				}
			}
			if moved != tc.wantReplaceUnknown {
				t.Fatalf("destination move dispatched = %v, want %v: commands were %v", moved, tc.wantReplaceUnknown, commands)
			}
			if !strings.Contains(err.Error(), tc.wantStep) {
				t.Fatalf("the upload error no longer names the step it failed in: %v", err)
			}
			// Every step's lost reply is an unread command; only the move's can
			// have changed the destination.
			if !errors.Is(err, ErrCommandOutcomeUnknown) {
				t.Fatalf("the transport marker lost the unknown marker, so a caller cannot tell it from a failure: %v", err)
			}
			if got := errors.Is(err, ErrReplaceOutcomeUnknown); got != tc.wantReplaceUnknown {
				t.Fatalf("ErrReplaceOutcomeUnknown = %v for the %s step, want %v: %v", got, tc.name, tc.wantReplaceUnknown, err)
			}
		})
	}
}

// TestUploadSudoFileObservedAnswersAreSettled pairs the case above from the same
// first privileged step: a refusal and an observed nonzero exit stay failures and
// carry no unknown marker.
func TestUploadSudoFileObservedAnswersAreSettled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(request *gossh.Request, ch gossh.Channel)
	}{
		{
			name: "refusal",
			answer: func(request *gossh.Request, _ gossh.Channel) {
				_ = request.Reply(false, nil)
			},
		},
		{
			name: "observed exit 7",
			answer: func(request *gossh.Request, ch gossh.Channel) {
				if request.Reply(true, nil) != nil {
					return
				}
				_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{7}))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
				request := p.awaitExec(reqs)
				if request == nil {
					return
				}
				tc.answer(request, ch)
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := testClientOverPeer(peer).UploadSudoFile(ctx, "/etc/amnezia/probe.conf", []byte("candidate"), 0600)

			if err == nil {
				t.Fatal("a settled failure reached the caller as success")
			}
			if errors.Is(err, ErrCommandOutcomeUnknown) {
				t.Fatalf("a settled failure carries the unknown marker: %v", err)
			}
			if errors.Is(err, ErrReplaceOutcomeUnknown) {
				t.Fatalf("a settled failure carries the replacement marker: %v", err)
			}
		})
	}
}

// TestUploadSudoFileSettledMoveAnswersStayFailures pairs the boundary case from
// the move itself: a refusal and an observed nonzero exit at the one step that can
// replace the destination were read, so they settle the question and stay ordinary
// failures rather than becoming "may have been saved".
func TestUploadSudoFileSettledMoveAnswersStayFailures(t *testing.T) {
	const target = "/opt/amnezia-probe/settings.conf"

	for _, tc := range []struct {
		name  string
		reply uploadReply
	}{
		{name: "refusal", reply: uploadRefuse},
		{name: "observed exit 7", reply: uploadExit7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startUploadStepPeer(t, func(index int, _ string) uploadReply {
				if index == 3 {
					return tc.reply
				}
				return uploadAck
			})
			client := uploadStepClient(t, peer)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := client.UploadSudoFile(ctx, target, []byte("candidate"), 0600)

			if err == nil {
				t.Fatal("a settled move failure reached the caller as success")
			}
			if commands := peer.commands(); len(commands) < 4 || !strings.HasPrefix(strings.TrimSpace(commands[3]), "mv ") {
				t.Fatalf("the case did not reach the destination move: commands were %v", commands)
			}
			if errors.Is(err, ErrCommandOutcomeUnknown) {
				t.Fatalf("a settled move failure carries the unknown marker: %v", err)
			}
			if errors.Is(err, ErrReplaceOutcomeUnknown) {
				t.Fatalf("a settled move failure carries the replacement marker: %v", err)
			}
		})
	}
}
