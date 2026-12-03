package awg

import (
	"context"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// pinnedUserspaceHost models the pinned userspace engine's `awg showconf`
// rendering for the two AWG 3.x options: the UAPI reports both booleans
// unconditionally, so the running interface prints RandomTrailers and
// DisableCookies explicitly as "on"/"off" even when the saved file omits them.
// Like the real tool, it never prints awg-quick-only directives. Everything
// else is the stateful fresh-install host.
type pinnedUserspaceHost struct {
	*rework4Host
	randomTrailers string
	disableCookies string
}

func (h *pinnedUserspaceHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	out, errOut, code, err := h.rework4Host.RunSudoCommand(ctx, cmd)
	if err != nil || code != 0 || !strings.Contains(cmd, "showconf awg0") {
		return out, errOut, code, err
	}
	rendered := make([]string, 0, 8)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Address = "),
			strings.HasPrefix(trimmed, "MTU = "),
			strings.HasPrefix(trimmed, "Table = "),
			strings.HasPrefix(trimmed, "RandomTrailers = "),
			strings.HasPrefix(trimmed, "DisableCookies = "):
			continue
		}
		rendered = append(rendered, line)
		if strings.EqualFold(trimmed, "[Interface]") {
			rendered = append(rendered,
				"RandomTrailers = "+h.randomTrailers,
				"DisableCookies = "+h.disableCookies)
		}
	}
	return strings.Join(rendered, "\n") + "\n", errOut, code, err
}

func boolPtr(v bool) *bool { return &v }

// installWithPinnedReadback runs a fresh install through the real entry point
// against the pinned-userspace fixture, with the readback window narrowed to
// one attempt so a mismatch fails promptly.
func installWithPinnedReadback(t *testing.T, h *pinnedUserspaceHost, opts map[string]any) (*models.Server, error) {
	t.Helper()
	attempts, delay := awgFreshVerifyAttempts, awgFreshVerifyDelay
	awgFreshVerifyAttempts, awgFreshVerifyDelay = 1, 0
	t.Cleanup(func() {
		awgFreshVerifyAttempts, awgFreshVerifyDelay = attempts, delay
	})
	mgr := NewAWGManager(&testAWGSSHProvider{client: h})
	server := &models.Server{ID: 706, Host: "198.51.100.73", Protocols: map[string]any{"other": "retained"}}
	return server, mgr.Install(context.Background(), server, opts)
}

// A fresh install must be accepted when the saved configuration and the running
// interface describe the same effective state, including the pinned userspace
// engine's explicit "off" for the two flags a compatibility-mode configuration
// omits. A real on/off disagreement in either direction must still fail closed
// without publishing installed metadata.
func TestFreshAWGInstallAcceptsPinnedUserspaceCompatibilityReadback(t *testing.T) {
	cases := []struct {
		name             string
		headerProtection *bool
		randomTrailers   string
		disableCookies   string
		wantErrorPart    string
	}{
		{
			name:           "default_on",
			randomTrailers: "on",
			disableCookies: "on",
		},
		{
			name:             "compatibility_mode_saved_flags_omitted",
			headerProtection: boolPtr(false),
			randomTrailers:   "off",
			disableCookies:   "off",
		},
		{
			name:             "saved_on_runtime_off_is_not_success",
			headerProtection: boolPtr(true),
			randomTrailers:   "off",
			disableCookies:   "off",
			wantErrorPart:    "running AWG interface does not match",
		},
		{
			name:             "saved_omitted_runtime_on_is_not_success",
			headerProtection: boolPtr(false),
			randomTrailers:   "on",
			disableCookies:   "on",
			wantErrorPart:    "running AWG interface does not match",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &pinnedUserspaceHost{
				rework4Host:    newRework4Host(t, "missing"),
				randomTrailers: tc.randomTrailers,
				disableCookies: tc.disableCookies,
			}
			opts := map[string]any{"port": "51820"}
			if tc.headerProtection != nil {
				opts["awg_header_protection"] = *tc.headerProtection
			}

			server, err := installWithPinnedReadback(t, h, opts)

			// The explicit opt-out must actually omit both flags on disk; the
			// accepted case cannot be a config that still asked for them.
			if tc.headerProtection != nil && !*tc.headerProtection {
				saved := h.config
				if strings.Contains(saved, "RandomTrailers = ") || strings.Contains(saved, "DisableCookies = ") {
					t.Fatalf("compatibility install did not omit the two disabled flags on disk:\n%s", saved)
				}
			}

			if tc.wantErrorPart == "" {
				if err != nil {
					t.Fatalf("matching saved and running state reported failure: %v", err)
				}
				meta, ok := server.Protocols["awg"].(map[string]any)
				if !ok {
					t.Fatal("verified install did not publish AWG metadata")
				}
				pub, err := ExtractServerPublicKey(h.config)
				if err != nil {
					t.Fatalf("saved configuration has no readable identity: %v", err)
				}
				if meta["public_key"] != pub || meta["port"] != "51820" {
					t.Fatalf("published metadata %v does not match the saved installation", meta)
				}
				return
			}

			if err == nil {
				t.Fatal("genuine on/off disagreement reported success")
			}
			if !strings.Contains(err.Error(), tc.wantErrorPart) {
				t.Fatalf("error %q does not report %q", err, tc.wantErrorPart)
			}
			assertNoMetadataPublished(t, server)
		})
	}
}
