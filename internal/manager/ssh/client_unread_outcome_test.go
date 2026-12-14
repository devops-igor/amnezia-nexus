package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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

// TestUploadSudoFileAcknowledgementLossIsUnknown is the raw-save site's transport
// half: the method the handler calls loses its first privileged acknowledgement
// and reports that through its own wrapping, which still carries the marker.
func TestUploadSudoFileAcknowledgementLossIsUnknown(t *testing.T) {
	peer := startExecPeer(t, func(p *execPeer, ch gossh.Channel, reqs <-chan *gossh.Request) {
		_ = p.awaitExec(reqs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := testClientOverPeer(peer).UploadSudoFile(ctx, "/etc/amnezia/probe.conf", []byte("candidate"), 0600)

	if peer.execSeen.Load() != 1 {
		t.Fatalf("peer received %d exec requests, want 1: the write was not started, so this case proves nothing", peer.execSeen.Load())
	}
	if err == nil {
		t.Fatal("an upload whose acknowledgement was lost returned no error")
	}
	if !errors.Is(err, ErrCommandOutcomeUnknown) {
		t.Fatalf("the wrapped upload error lost the unknown marker, so a caller cannot tell it from a failure: %v", err)
	}
	// The wrapper must still say which step it was in; the marker is additive to
	// that detail, not a replacement for it.
	if !strings.Contains(err.Error(), "failed to create secure staging directory") {
		t.Fatalf("the upload error no longer names the step it failed in: %v", err)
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
		})
	}
}
