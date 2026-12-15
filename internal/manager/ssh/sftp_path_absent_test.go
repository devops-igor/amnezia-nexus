package ssh

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

// TestSFTPPathAbsentClassification pins the predicate that decides whether a stat
// failure means "no such file" or "could not ask", so an operation cannot report
// an unreachable path as absent.
func TestSFTPPathAbsentClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"not exist sentinel", os.ErrNotExist, true},
		{"wrapped not exist", fmt.Errorf("stat: %w", os.ErrNotExist), true},
		{"peer text", errors.New("file does not exist"), true},
		{"peer text without prefix", errors.New("no such file, path does not exist"), true},
		{"unreachable", errors.New("connection lost"), false},
		{"closed channel", errors.New("EOF"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sftpPathAbsent(tc.err); got != tc.want {
				t.Fatalf("sftpPathAbsent(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
