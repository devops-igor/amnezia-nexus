package awg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// A non-secret marker standing in for whatever a managed host or a transport
// library may emit. It must never appear in the error the install handler logs.
const requiredStepRemoteMarker = "synthetic-remote-only-marker-1045"

// A required step that fails must stay diagnosable through its phase and its
// outcome (exit status or a bounded transport category) while the remote text
// that accompanied the failure is dropped, and no metadata may be published.
func TestRequiredProvisioningFailureKeepsPhaseAndOutcomeWithoutRemoteText(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(*rework4Host)
		wantErrPart []string
		wantErrIs   error
	}{
		{
			name: "nonzero_exit_stderr",
			mutate: func(h *rework4Host) {
				h.copyConfigErr = true
				h.stepStderr = requiredStepRemoteMarker
			},
			wantErrPart: []string{"AWG configuration copy failed", "(exit 1)"},
		},
		{
			name: "lost_reply_transport_text",
			mutate: func(h *rework4Host) {
				h.copyConfigErr = true
				h.transportUnknown = true
				h.stepTransportErr = fmt.Errorf("ssh: dispatch to managed host failed: %s", requiredStepRemoteMarker)
			},
			wantErrPart: []string{"AWG configuration copy failed", "SSH transport error"},
		},
		{
			name: "lost_reply_timeout",
			mutate: func(h *rework4Host) {
				h.copyConfigErr = true
				h.transportUnknown = true
				h.stepTransportErr = fmt.Errorf("%w: %v (%s)", ssh.ErrCommandTimeout, context.DeadlineExceeded, requiredStepRemoteMarker)
			},
			wantErrPart: []string{"AWG configuration copy failed", "timed out"},
			wantErrIs:   context.DeadlineExceeded,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRework4Host(t, "missing")
			tc.mutate(h)
			server, err := installWithFreshProvisioning(t, h)
			if err == nil {
				t.Fatal("unproven installation reported success")
			}
			for _, part := range tc.wantErrPart {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not report %q", err, part)
				}
			}
			if strings.Contains(err.Error(), requiredStepRemoteMarker) {
				t.Errorf("operator-visible error copied remote text: %q", err)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Errorf("error %q does not preserve %v", err, tc.wantErrIs)
			}
			assertNoMetadataPublished(t, server)
		})
	}
}

// Every transport category the required steps can return is bounded: safe
// sentinels stay matchable and no other text passes through.
func TestRequiredStepTransportErrorKeepsOnlySafeCategories(t *testing.T) {
	cases := []struct {
		name   string
		in     error
		want   string
		wantIs error
	}{
		{
			name:   "deadline",
			in:     fmt.Errorf("dial: %w", context.DeadlineExceeded),
			want:   "timed out",
			wantIs: context.DeadlineExceeded,
		},
		{
			name:   "command_timeout",
			in:     fmt.Errorf("%w: %v %s", ssh.ErrCommandTimeout, context.DeadlineExceeded, requiredStepRemoteMarker),
			want:   "timed out",
			wantIs: context.DeadlineExceeded,
		},
		{
			name:   "canceled",
			in:     fmt.Errorf("aborted: %w", context.Canceled),
			want:   "canceled",
			wantIs: context.Canceled,
		},
		{
			name:   "not_connected",
			in:     fmt.Errorf("pool: %w", ssh.ErrNotConnected),
			want:   "SSH connection unavailable",
			wantIs: ssh.ErrNotConnected,
		},
		{
			name: "unknown",
			in:   fmt.Errorf("ssh: handshake with operator@managed-host failed: %s", requiredStepRemoteMarker),
			want: "SSH transport error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := requiredStepTransportError(tc.in)
			if got == nil {
				t.Fatal("transport error was dropped")
			}
			if !strings.Contains(got.Error(), tc.want) {
				t.Errorf("classification = %q, want it to report %q", got, tc.want)
			}
			if strings.Contains(got.Error(), requiredStepRemoteMarker) {
				t.Errorf("classification exported raw transport text: %q", got)
			}
			if tc.wantIs != nil && !errors.Is(got, tc.wantIs) {
				t.Errorf("classification %q does not wrap %v", got, tc.wantIs)
			}
			if tc.wantIs == nil && got.Error() != "SSH transport error" {
				t.Errorf("unknown transport text = %q, want the fixed bounded message", got)
			}
		})
	}
}
