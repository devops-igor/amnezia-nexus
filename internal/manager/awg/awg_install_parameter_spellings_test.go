package awg

import (
	"context"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
)

// The parameter table in the health package is the definition of which stored
// keys name which verified parameter. A converged repeat must make every one of
// those spellings describe the installation the saved configuration proves — and
// remove every spelling of a parameter that configuration does not carry — because
// the panel's readers resolve the parameter from any of them.
//
// Expected values come from the product's own parser rather than from a list in
// this test, and the expected spellings come from the shared table, so this test
// fails if either side drifts from the other.
func TestAWGConvergedRepeatRefreshesEveryStoredSpelling(t *testing.T) {
	cases := []struct {
		name             string
		params           map[string]any
		headerProtection bool
	}{
		{
			name:             "header_protection_enabled",
			params:           map[string]any{"port": "51820", "awg_profile": "standard"},
			headerProtection: true,
		},
		{
			name:             "header_protection_disabled",
			params:           map[string]any{"port": "51820", "awg_profile": "standard", "awg_header_protection": false},
			headerProtection: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, mgr, server, installed := newConvergedAWGHost(t, tc.params)
			verified, _, err := ParseServerConfig(installed)
			if err != nil {
				t.Fatalf("parse the installed configuration: %v", err)
			}

			meta, ok := server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("the first install published no AWG record")
			}
			clientOnly := map[string]string{}
			for _, key := range []string{"i1", "i2", "i3", "i4", "i5", "content_padding_addition", "dns1", "subnet_ip"} {
				value, _ := meta[key].(string)
				clientOnly[key] = value
			}

			// Seed a distinguishable stale value under every spelling the table
			// defines, in every container a consumer reads.
			spellings := map[string][]string{}
			for _, param := range health.AWGParameters() {
				keys := health.AWGParameterKeys(param.Canonical)
				if len(keys) == 0 {
					t.Fatalf("the table defines %q with no spellings", param.Canonical)
				}
				spellings[param.Canonical] = keys
				for _, spelling := range keys {
					for _, container := range awgMetadataContainers(meta) {
						container[spelling] = "stale-" + spelling
					}
				}
			}

			before := len(h.commands)
			if err := mgr.Install(context.Background(), server, tc.params); err != nil {
				t.Fatalf("converged repeat reported failure: %v", err)
			}

			meta, ok = server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("the converged repeat lost the AWG record")
			}
			containers := awgMetadataContainers(meta)
			if len(containers) != 3 {
				t.Fatalf("the repeat left %d parameter containers, want the record and both nested maps", len(containers))
			}
			for canonical, keys := range spellings {
				want := verified[canonical]
				for _, container := range containers {
					for _, spelling := range keys {
						got, present := container[spelling]
						if want == "" {
							if present {
								t.Errorf("%q = %v survived although the saved configuration does not carry %s", spelling, got, canonical)
							}
							continue
						}
						if !present || got != want {
							t.Errorf("%q = %v, want the verified value %q of %s", spelling, got, want, canonical)
						}
					}
				}
			}
			// The client-only material cannot come from the saved configuration,
			// so the repeat must not touch it, and the record's port must be the
			// verified listen port rather than a stale alias.
			for key, want := range clientOnly {
				if got, _ := meta[key].(string); got != want {
					t.Errorf("client-only %q = %q, want the preserved %q", key, got, want)
				}
			}
			if h.config != installed {
				t.Fatal("the converged repeat replaced the saved configuration")
			}
			if server.Protocols["other"] != "retained" {
				t.Error("the converged repeat changed an unrelated protocol record")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
		})
	}
}
