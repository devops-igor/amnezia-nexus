package awg

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Required fresh-provisioning commands, in issue order. A failure at one of
// them must stop the installation: the later steps must not run and none of
// them may be retried to obtain a success.
const (
	cmdConfigCopy = "docker cp '/tmp/_amnz_awg0.conf'"
	cmdStartCopy  = "docker cp '/tmp/_amnz_start.sh'"
	cmdChmod      = "chmod +x /opt/amnezia/start.sh"
	cmdRestart    = "docker restart"
)

var freshInstallRequiredSteps = []string{cmdConfigCopy, cmdStartCopy, cmdChmod, cmdRestart}

// installWithFreshProvisioning runs a non-preserving (fresh) install through
// the stateful host. The runtime readback is bounded to one attempt so
// mismatch cases fail promptly instead of waiting out the production window.
func installWithFreshProvisioning(t *testing.T, h *rework4Host) (*models.Server, error) {
	t.Helper()
	attempts, delay := awgFreshVerifyAttempts, awgFreshVerifyDelay
	awgFreshVerifyAttempts, awgFreshVerifyDelay = 1, 0
	t.Cleanup(func() {
		awgFreshVerifyAttempts, awgFreshVerifyDelay = attempts, delay
	})
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 704, Host: "198.51.100.71", Protocols: map[string]any{"other": "retained"}}
	err := mgr.Install(context.Background(), server, map[string]any{"port": "51820"})
	return server, err
}

func countAWGCommands(h *rework4Host, marker string) int {
	count := 0
	for _, cmd := range h.commands {
		if strings.Contains(cmd, marker) {
			count++
		}
	}
	return count
}

func firstAWGCommandIndex(h *rework4Host, marker string) int {
	for i, cmd := range h.commands {
		if strings.Contains(cmd, marker) {
			return i
		}
	}
	return -1
}

func assertOnlyStepsIssued(t *testing.T, h *rework4Host, issued []string) {
	t.Helper()
	for _, marker := range freshInstallRequiredSteps {
		want := 0
		for _, allowed := range issued {
			if allowed == marker {
				want = 1
			}
		}
		if got := countAWGCommands(h, marker); got != want {
			t.Errorf("required step %q ran %d times, want %d", marker, got, want)
		}
	}
}

func assertNoMetadataPublished(t *testing.T, server *models.Server) {
	t.Helper()
	if meta, ok := server.Protocols["awg"]; ok {
		t.Fatalf("failed installation published AWG metadata: %v", meta)
	}
	if got := server.Protocols["other"]; got != "retained" {
		t.Fatalf("unrelated protocol metadata changed: %v", got)
	}
}

// A successful fresh install may publish metadata only from the configuration
// that was actually saved and is actually running, and each required step
// runs exactly once.
func TestFreshAWGInstallPublishesOnlyVerifiedInstallation(t *testing.T) {
	h := newRework4Host(t, "missing")
	server, err := installWithFreshProvisioning(t, h)
	if err != nil {
		t.Fatalf("fresh install failed: %v", err)
	}

	saved := h.config
	if strings.TrimSpace(saved) == "" {
		t.Fatal("install reported success without a saved configuration")
	}
	pub, err := ExtractServerPublicKey(saved)
	if err != nil {
		t.Fatalf("saved configuration has no readable identity: %v", err)
	}

	meta, ok := server.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("successful install did not publish AWG metadata")
	}
	if meta["public_key"] != pub {
		t.Errorf("published identity %v does not match saved identity %s", meta["public_key"], pub)
	}
	if meta["port"] != "51820" {
		t.Errorf("published port %v does not match the requested port 51820", meta["port"])
	}
	if got := server.Protocols["other"]; got != "retained" {
		t.Errorf("unrelated protocol metadata changed: %v", got)
	}

	savedSections, err := installedAWGSections(saved)
	if err != nil {
		t.Fatalf("saved configuration is not parseable: %v", err)
	}
	liveSections, err := installedAWGSections(h.runtime)
	if err != nil {
		t.Fatalf("running configuration is not parseable: %v", err)
	}
	if !reflect.DeepEqual(savedSections, liveSections) {
		t.Fatal("install reported success although the running interface differs from the saved configuration")
	}

	assertOnlyStepsIssued(t, h, freshInstallRequiredSteps)
}

// A required step that fails, exits non-zero, or loses its reply after the
// effect may have applied must be reported as a failure. Nothing is published,
// later steps do not run, and the failed work is neither retried nor replaced.
func TestFreshAWGInstallRequiredStepFailureIsNotSuccess(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(*rework4Host)
		failed      string
		issued      []string
		wantErrPart string
	}{
		{
			name:        "config_copy_exit",
			mutate:      func(h *rework4Host) { h.copyConfigErr = true },
			failed:      cmdConfigCopy,
			issued:      freshInstallRequiredSteps[:1],
			wantErrPart: "AWG configuration copy failed",
		},
		{
			// The copy landed but the reply was lost: the outcome is unknown,
			// not success, and the copy must not be issued again. The raw
			// transport text is replaced by a bounded category.
			name:        "config_copy_lost_reply",
			mutate:      func(h *rework4Host) { h.copyConfigErr = true; h.transportUnknown = true },
			failed:      cmdConfigCopy,
			issued:      freshInstallRequiredSteps[:1],
			wantErrPart: "AWG configuration copy failed: SSH transport error",
		},
		{
			name:        "startup_script_copy_exit",
			mutate:      func(h *rework4Host) { h.copyStartErr = true },
			failed:      cmdStartCopy,
			issued:      freshInstallRequiredSteps[:2],
			wantErrPart: "AWG startup-script copy failed",
		},
		{
			name:        "startup_script_permission_exit",
			mutate:      func(h *rework4Host) { h.chmodErr = true },
			failed:      cmdChmod,
			issued:      freshInstallRequiredSteps[:3],
			wantErrPart: "AWG startup-script permission change failed",
		},
		{
			name:        "service_restart_exit",
			mutate:      func(h *rework4Host) { h.restartErr = true },
			failed:      cmdRestart,
			issued:      freshInstallRequiredSteps,
			wantErrPart: "AWG service restart failed",
		},
		{
			name:        "service_restart_lost_reply",
			mutate:      func(h *rework4Host) { h.restartErr = true; h.transportUnknown = true },
			failed:      cmdRestart,
			issued:      freshInstallRequiredSteps,
			wantErrPart: "AWG service restart failed: SSH transport error",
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
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("error %q does not preserve the cause %q", err, tc.wantErrPart)
			}
			assertNoMetadataPublished(t, server)
			assertOnlyStepsIssued(t, h, tc.issued)

			failedAt := firstAWGCommandIndex(h, tc.failed)
			if failedAt < 0 {
				t.Fatalf("failing command %q was never issued", tc.failed)
			}
			for _, cmd := range h.commands[failedAt+1:] {
				for _, forbidden := range []string{"docker rm", "docker run", "docker pull", "docker build", "docker restart", "wireguard_server_private_key"} {
					if strings.Contains(cmd, forbidden) {
						t.Errorf("installation was retried or reinitialized after a failure: %s", cmd)
					}
				}
			}
		})
	}
}

// The runtime readback waits a bounded, read-only interval for a refreshed
// container's interface to come up. The wait must not repeat any mutating step.
func TestFreshAWGInstallWaitsForRunningInterface(t *testing.T) {
	attempts, delay := awgFreshVerifyAttempts, awgFreshVerifyDelay
	awgFreshVerifyAttempts, awgFreshVerifyDelay = 3, 0
	t.Cleanup(func() {
		awgFreshVerifyAttempts, awgFreshVerifyDelay = attempts, delay
	})

	h := newRework4Host(t, "missing")
	h.runtimePendingAttempts = 2
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 705, Host: "198.51.100.72", Protocols: map[string]any{}}
	if err := mgr.Install(context.Background(), server, map[string]any{"port": "51820"}); err != nil {
		t.Fatalf("bounded readback must tolerate a starting interface: %v", err)
	}
	if h.showconfCalls != 3 {
		t.Fatalf("observed the running interface %d times, want 3", h.showconfCalls)
	}
	if _, ok := server.Protocols["awg"]; !ok {
		t.Fatal("install did not publish metadata after the interface came up")
	}
	assertOnlyStepsIssued(t, h, freshInstallRequiredSteps)
}

// Cancellation between readback observations stops the bounded wait instead of
// holding the request until its budget expires.
func TestFreshAWGInterfaceWaitStopsOnCancellation(t *testing.T) {
	attempts, delay := awgFreshVerifyAttempts, awgFreshVerifyDelay
	awgFreshVerifyAttempts, awgFreshVerifyDelay = 5, time.Hour
	t.Cleanup(func() {
		awgFreshVerifyAttempts, awgFreshVerifyDelay = attempts, delay
	})

	h := newRework4Host(t, "running")
	h.runtimeErr = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	err := mgr.waitForFreshAWGRuntime(ctx, h, "amnezia-awg2", h.config)
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("canceled wait returned %v, want an interruption error", err)
	}
}

// A container that exists but whose saved configuration or running interface
// does not match the intended installation is not a successful install.
func TestFreshAWGInstallReadbackMismatchIsNotSuccess(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(*rework4Host)
		wantErrPart string
	}{
		{
			name:        "saved_config_unreadable",
			mutate:      func(h *rework4Host) { h.readErr = true },
			wantErrPart: "cannot confirm the saved AWG configuration",
		},
		{
			name:        "saved_config_missing",
			mutate:      func(h *rework4Host) { h.savedConfigOverride = " " },
			wantErrPart: "cannot confirm the saved AWG configuration",
		},
		{
			name:        "saved_config_differs",
			mutate:      func(h *rework4Host) { h.savedConfigOverride = h.config },
			wantErrPart: "saved AWG configuration does not match the requested installation",
		},
		{
			name:        "running_interface_unreadable",
			mutate:      func(h *rework4Host) { h.runtimeErr = true },
			wantErrPart: "running AWG interface does not match",
		},
		{
			name:        "running_interface_differs",
			mutate:      func(h *rework4Host) { h.staleRuntime = true },
			wantErrPart: "running AWG interface does not match",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRework4Host(t, "missing")
			tc.mutate(h)
			server, err := installWithFreshProvisioning(t, h)
			if err == nil {
				t.Fatal("unverified installation reported success")
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("error %q does not report %q", err, tc.wantErrPart)
			}
			assertNoMetadataPublished(t, server)
			// Verification is a readback only: every mutating step ran once
			// and was not repeated to chase a passing state.
			assertOnlyStepsIssued(t, h, freshInstallRequiredSteps)
		})
	}
}

// A fresh installation is published by the container this call creates, so the
// publication rule that an identical repeat applies must gate the fresh path's
// success too: a container whose effective binding does not cover the address
// this server advertises serves nothing a client can reach, and reporting it as
// installed publishes metadata for an endpoint that is not there.
//
// The wildcard binding is the control: the panel's own `-p port:port/udp` asks
// Docker for every address, and that installation still succeeds.
func TestFreshAWGInstallRequiresCoveringPublication(t *testing.T) {
	cases := []struct {
		name    string
		hostIP  string
		wantErr bool
	}{
		{name: "wildcard_binding_covers_advertised_address", hostIP: "0.0.0.0"},
		{name: "restricted_binding_does_not_cover_advertised_address", hostIP: "127.0.0.1", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRework4Host(t, "missing")
			h.publishedHostIP = tc.hostIP

			server, err := installWithFreshProvisioning(t, h)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("a fresh installation publishing its address was refused: %v", err)
				}
				if _, ok := server.Protocols["awg"]; !ok {
					t.Fatal("successful fresh install published no AWG metadata")
				}
				// The verification is a readback: the required steps still ran
				// exactly once and nothing was retried.
				assertOnlyStepsIssued(t, h, freshInstallRequiredSteps)
				return
			}
			if err == nil {
				t.Fatal("a fresh install whose publication does not cover the advertised address reported success")
			}
			if !errors.Is(err, ErrAWGInstallAddressNotPublished) {
				t.Fatalf("failure is not typed as an unpublished address: %v", err)
			}
			if errors.Is(err, ErrAWGInstallPortNotPublished) {
				t.Errorf("an address-only mismatch was reported as an unpublished port: %v", err)
			}
			for _, want := range []string{"51820", "does not cover the address this server advertises"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not name %q", err, want)
				}
			}
			assertNoMetadataPublished(t, server)
			assertOnlyStepsIssued(t, h, freshInstallRequiredSteps)
			// The refusal is the last observation of the attempt: nothing is
			// reissued, reinitialized or retried to reach a passing state.
			refusedAt := -1
			for i, cmd := range h.commands {
				if strings.Contains(cmd, "NetworkSettings.Ports") {
					refusedAt = i
				}
			}
			if refusedAt < 0 {
				t.Fatal("the fresh install never inspected the container's publication")
			}
			for _, cmd := range h.commands[refusedAt+1:] {
				for _, marker := range []string{"docker rm", "docker run", "docker pull", "docker build", "docker restart", "_amnz_awg0.conf", "_amnz_start.sh"} {
					if strings.Contains(cmd, marker) {
						t.Errorf("the refused installation was retried or reinitialized: %s", cmd)
					}
				}
			}
		})
	}
}

// The publication is verified against the address the server advertises, so a
// caller that cannot name the server cannot establish that its installation is
// reachable. That is a refusal, not an unverified success: the alternative is
// the defect this check exists to prevent, reported by a caller that simply had
// no address to check.
func TestFreshAWGInstallRequiresTheServerItVerifies(t *testing.T) {
	h := newRework4Host(t, "missing")
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})

	err := mgr.initializeServerKeysAndConfig(context.Background(), h, "51820", &AWGParams{MTU: "1280"})
	if err == nil {
		t.Fatal("an installation that cannot name its server reported success")
	}
	if !strings.Contains(err.Error(), "without the server it belongs to") {
		t.Fatalf("error %q does not report the missing server", err)
	}
	if len(h.commands) != 0 {
		t.Fatalf("the refused installation issued remote commands: %v", h.commands)
	}
}
