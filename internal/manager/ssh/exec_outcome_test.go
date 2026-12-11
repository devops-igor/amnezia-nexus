package ssh

import (
	"context"
	"errors"
	"fmt"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// TestCommandOutcomeUnknownClassification pins the three outcomes a caller must
// tell apart. A command that reported an exit status is settled even when that
// status is a failure; a command whose terminal status was never read left the
// remote state unestablished, and that is the only case the callers may answer
// as unknown.
func TestCommandOutcomeUnknownClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"reported non-zero exit", &gossh.ExitError{}, false},
		{"missing terminal status", &gossh.ExitMissingError{}, true},
		{"wrapped missing terminal status", fmt.Errorf("run mtproxyl restart: %w", &gossh.ExitMissingError{}), true},
		{"transport timeout", fmt.Errorf("%w: %v", ErrCommandTimeout, context.DeadlineExceeded), true},
		{"caller deadline", context.DeadlineExceeded, true},
		{"caller cancellation", context.Canceled, true},
		{"other transport failure", errors.New("connection reset"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommandOutcomeUnknown(tc.err); got != tc.want {
				t.Fatalf("CommandOutcomeUnknown(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
