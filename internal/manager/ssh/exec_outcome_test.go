package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// TestCommandOutcomeUnknownClassification pins the answers a caller must be able
// to tell apart. A command that reported an exit status is settled even when that
// status is a failure; a command whose terminal result was never read left the
// remote state unestablished, and that is the only case a caller may answer as
// unknown. The transport shapes below are what a connection that ends
// mid-command produces, including the I/O error x/crypto reports from Start when
// the peer received the exec request but never acknowledged it.
func TestCommandOutcomeUnknownClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"reported non-zero exit", &gossh.ExitError{}, false},
		{"explicit refusal", errors.New(`ssh: command probe failed`), false},
		{"refusal wrapped by this package", fmt.Errorf("failed to start command: %w", errors.New(`ssh: command probe failed`)), false},
		{"plain transport failure of another kind", errors.New("ssh: handshake failed"), false},
		{"missing terminal status", &gossh.ExitMissingError{}, true},
		{"wrapped missing terminal status", fmt.Errorf("run restart: %w", &gossh.ExitMissingError{}), true},
		{"dispatch lost before acknowledgement", fmt.Errorf("%w: %w", ErrCommandOutcomeUnknown, io.EOF), true},
		{"transport timeout", fmt.Errorf("%w: %v", ErrCommandTimeout, context.DeadlineExceeded), true},
		{"caller deadline", context.DeadlineExceeded, true},
		{"caller cancellation", context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommandOutcomeUnknown(tc.err); got != tc.want {
				t.Fatalf("CommandOutcomeUnknown(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestCommandOutcomeUnknownMarkerIsExact pins the narrower answer. The marker
// itself is only present when RunSession knows the request may have reached the
// peer; a bare caller context error and a library missing-status error carry no
// such statement, even though the conservative predicate above answers
// "unestablished" for them.
func TestCommandOutcomeUnknownMarkerIsExact(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"caller cancellation", context.Canceled, false},
		{"library missing-status error", &gossh.ExitMissingError{}, false},
		{"observed failure", &gossh.ExitError{}, false},
		{"explicit refusal", errors.New(`ssh: command probe failed`), false},
		{"marked unknown", fmt.Errorf("%w: %w", ErrCommandOutcomeUnknown, io.EOF), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := errors.Is(tc.err, ErrCommandOutcomeUnknown); got != tc.want {
				t.Fatalf("errors.Is(%v, ErrCommandOutcomeUnknown) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestAwaitResultPrefersAnArrivedAnswer pins the precedence between the two facts
// that can be present at the same moment: a phase result this package read, and a
// caller that stopped waiting. The result wins, because the marker means "no
// usable result" — returning it for an answer that was read would hide a settled
// command, or a definite refusal, behind an answer that invites an unsafe retry.
func TestAwaitResultPrefersAnArrivedAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resCh := make(chan error, 1)
	sentinel := &gossh.ExitError{}
	resCh <- sentinel

	result, arrived := awaitResult(ctx, resCh)
	if !arrived {
		t.Fatal("a result that had already arrived was reported as unread")
	}
	if result != sentinel {
		t.Fatalf("result = %v, want the arrived result", result)
	}
}

// TestAwaitResultReportsAbandonmentWhenNothingArrived is the control: with the
// caller gone and no result in hand, nothing was read and the caller must not be
// handed a settled answer.
func TestAwaitResultReportsAbandonmentWhenNothingArrived(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, arrived := awaitResult(ctx, make(chan error, 1))
	if arrived {
		t.Fatalf("an unread phase was reported as settled with %v", result)
	}
}
