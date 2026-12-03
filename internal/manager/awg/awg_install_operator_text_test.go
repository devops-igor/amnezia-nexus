package awg

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A managed node supplies the saved configuration, and the install refusal is
// rendered in the operator's panel. A value this code cannot read must be
// described, never repeated: otherwise a compromised node could put arbitrary
// text — including markup the browser may parse — into the panel's origin, and
// any node could dictate what the panel says. The dimension name stays in the
// message, so the operator can still tell which setting is malformed.
func TestAWGInstallConflictNeverRepeatsUnreadableNodeText(t *testing.T) {
	const marker = `<img src=x onerror="window.__injected=1">`
	cases := []struct {
		name      string
		rewrite   func(string) string
		dimension string
	}{
		{
			name: "mtu",
			rewrite: func(conf string) string {
				return strings.Replace(conf, "MTU = 1280", "MTU = "+marker, 1)
			},
			dimension: "MTU",
		},
		{
			name: "obfuscation_parameter",
			rewrite: func(conf string) string {
				return strings.Replace(conf, "Jc = ", "Jc = "+marker, 1)
			},
			dimension: "Jc",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"port": "51820", "awg_profile": "standard"}
			h, mgr, server, installed := newConvergedAWGHost(t, params)
			rewritten := tc.rewrite(installed)
			if rewritten == installed {
				t.Fatalf("fixture: no %s value to rewrite", tc.dimension)
			}
			h.config, h.runtime = rewritten, rewritten
			metadata := awgSnapshotAWGMetadata(t, server)

			err := mgr.Install(context.Background(), server, params)
			if err == nil {
				t.Fatal("an installation with an unreadable value was reported as converged")
			}
			if !errors.Is(err, ErrAWGInstallIntentConflict) {
				t.Fatalf("refusal is not typed as an intent conflict: %v", err)
			}
			text := err.Error()
			for _, leaked := range []string{marker, "onerror", "<"} {
				if strings.Contains(text, leaked) {
					t.Errorf("refusal repeats node-supplied text (%q): %q", leaked, text)
				}
			}
			for _, want := range []string{tc.dimension, "cannot read", "uninstall"} {
				if !strings.Contains(text, want) {
					t.Errorf("refusal %q does not name %q", text, want)
				}
			}
			if h.config != rewritten {
				t.Fatal("refused install replaced the saved configuration")
			}
			if got := awgSnapshotAWGMetadata(t, server); !reflect.DeepEqual(got, metadata) {
				t.Error("refused install rewrote the stored metadata")
			}
		})
	}
}

// The fixed description is the fallback, not the rule: an observation that is a
// number this code parsed is a bounded, typed value, and naming it is what tells
// the operator what the installed server actually has.
func TestAWGInstallConflictNamesNumericObservedValue(t *testing.T) {
	params := map[string]any{"port": "51820", "awg_profile": "standard"}
	h, mgr, server, installed := newConvergedAWGHost(t, params)
	rewritten := strings.Replace(installed, "MTU = 1280", "MTU = 1442", 1)
	if rewritten == installed {
		t.Fatal("fixture: no MTU value to rewrite")
	}
	h.config, h.runtime = rewritten, rewritten

	err := mgr.Install(context.Background(), server, params)
	if !errors.Is(err, ErrAWGInstallIntentConflict) {
		t.Fatalf("refusal is not typed as an intent conflict: %v", err)
	}
	for _, want := range []string{"MTU 1442", "MTU 1280", "server_config/save"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "cannot read") {
		t.Errorf("a numeric observation was described as unreadable: %q", err)
	}
}
