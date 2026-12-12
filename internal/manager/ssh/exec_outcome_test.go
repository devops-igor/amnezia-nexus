package ssh

import (
	"context"
	"fmt"
	"io"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// TestCommandOutcomeUnknownClassification pins the three outcomes a caller must
// tell apart. A command that reported an exit status is settled even when that
// status is a failure; a command whose terminal status was never read left the
// remote state unestablished, and that is the only case a caller may answer as
// unknown. The transport failures below are the shapes a connection that ends
// mid-command produces, including the one x/crypto reports from Start when the
// peer received the exec request but never acknowledged it.
func TestCommandOutcomeUnknownClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"reported non-zero exit", &gossh.ExitError{}, false},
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
