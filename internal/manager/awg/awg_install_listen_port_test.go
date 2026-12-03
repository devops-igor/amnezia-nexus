package awg

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// pinnedEnginePortHost models the pinned userspace engine's `awg showconf`
// rendering of the listen port. The engine prints the effective port with %u,
// so a port configured with leading zeros is read back as the same decimal
// number without them. Everything else is the stateful fresh-install host.
type pinnedEnginePortHost struct {
	*rework4Host
	delta   uint64
	drop    bool
	invalid bool
}

func (h *pinnedEnginePortHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	out, errOut, code, err := h.rework4Host.RunSudoCommand(ctx, cmd)
	if err != nil || code != 0 || !strings.Contains(cmd, "showconf awg0") {
		return out, errOut, code, err
	}
	rendered := make([]string, 0, 8)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		value, isPort := strings.CutPrefix(strings.TrimSpace(line), "ListenPort = ")
		switch {
		case !isPort:
			rendered = append(rendered, line)
		case h.drop:
		case h.invalid:
			rendered = append(rendered, "ListenPort = not-a-port")
		default:
			numeric, parseErr := strconv.ParseUint(value, 10, 32)
			if parseErr != nil {
				return "", "fixture: unparsable listen port", 1, parseErr
			}
			rendered = append(rendered, fmt.Sprintf("ListenPort = %d", numeric+h.delta))
		}
	}
	return strings.Join(rendered, "\n") + "\n", errOut, code, err
}

func installWithPinnedPortReadback(t *testing.T, h *pinnedEnginePortHost, port string) (*models.Server, error) {
	t.Helper()
	attempts, delay := awgFreshVerifyAttempts, awgFreshVerifyDelay
	awgFreshVerifyAttempts, awgFreshVerifyDelay = 1, 0
	t.Cleanup(func() {
		awgFreshVerifyAttempts, awgFreshVerifyDelay = attempts, delay
	})
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 708, Host: "198.51.100.74", Protocols: map[string]any{"other": "retained"}}
	return server, mgr.Install(context.Background(), server, map[string]any{"port": port})
}

// A validated install port is a number: the saved configuration keeps the
// requested spelling while the pinned engine reads the effective port back
// without leading zeros, so both spellings describe one installation. A
// genuinely different, missing or unparsable readback stays a failure that
// publishes no installed metadata and issues no extra mutating step.
func TestFreshAWGInstallComparesEffectiveListenPort(t *testing.T) {
	cases := []struct {
		name        string
		port        string
		delta       uint64
		drop        bool
		invalid     bool
		wantErrPart string
	}{
		{name: "canonical_decimal", port: "51820"},
		{name: "same_number_with_leading_zero", port: "051820"},
		{name: "different_numeric_port", port: "51820", delta: 1, wantErrPart: "running AWG interface does not match"},
		{name: "missing_runtime_port", port: "51820", drop: true, wantErrPart: "running AWG interface does not match"},
		{name: "unparsable_runtime_port", port: "51820", invalid: true, wantErrPart: "running AWG interface does not match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &pinnedEnginePortHost{
				rework4Host: newRework4Host(t, "missing"),
				delta:       tc.delta,
				drop:        tc.drop,
				invalid:     tc.invalid,
			}
			server, err := installWithPinnedPortReadback(t, h, tc.port)
			if !strings.Contains(h.config, "ListenPort = "+tc.port+"\n") {
				t.Fatalf("fixture disk did not keep the requested port spelling %q", tc.port)
			}
			if tc.wantErrPart != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
					t.Fatalf("unproven installation must fail: got %v", err)
				}
				assertNoMetadataPublished(t, server)
				assertOnlyStepsIssued(t, h.rework4Host, freshInstallRequiredSteps)
				return
			}
			if err != nil {
				t.Fatalf("equivalent saved and running listen port reported failure: %v", err)
			}
			meta, ok := server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("verified install did not publish AWG metadata")
			}
			if meta["port"] != tc.port {
				t.Fatalf("published port %v does not match the requested %q", meta["port"], tc.port)
			}
			if got := server.Protocols["other"]; got != "retained" {
				t.Fatalf("unrelated protocol metadata changed: %v", got)
			}
		})
	}
}

// The equivalence is limited to the listen port's numeric identity: an absent
// interface, an absent port or an unparsable value is never made equivalent.
func TestNormalizeAWGRuntimeListenPort(t *testing.T) {
	cases := []struct {
		name     string
		sections map[string]map[string]string
		want     string
		wantErr  bool
	}{
		{name: "missing_interface", sections: map[string]map[string]string{}},
		{name: "missing_port", sections: map[string]map[string]string{"[interface]": {"privatekey": "k"}}},
		{name: "padded_port", sections: map[string]map[string]string{"[interface]": {"listenport": "051820"}}, want: "51820"},
		{name: "canonical_port", sections: map[string]map[string]string{"[interface]": {"listenport": "51820"}}, want: "51820"},
		{name: "unparsable_port", sections: map[string]map[string]string{"[interface]": {"listenport": "not-a-port"}}, wantErr: true},
		{name: "zero_port", sections: map[string]map[string]string{"[interface]": {"listenport": "0"}}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := normalizeAWGRuntimeListenPort(tc.sections)
			if tc.wantErr {
				if err == nil {
					t.Fatal("unparsable listen port was accepted as equivalent")
				}
				return
			}
			if err != nil {
				t.Fatalf("listen port normalization failed: %v", err)
			}
			if got := tc.sections["[interface]"]["listenport"]; got != tc.want {
				t.Fatalf("listenport = %q, want %q", got, tc.want)
			}
		})
	}
}
