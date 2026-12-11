package awg

import (
	"context"
	"testing"
)

// awgRecordContainers returns the maps a stored AWG record carries its
// parameters in: the record itself and the nested parameter maps that backend
// attachment and reachability checks read. The test keeps its own copy so the
// assertions describe what consumers read rather than what the producer writes.
func awgRecordContainers(meta map[string]any) map[string]map[string]any {
	containers := map[string]map[string]any{"record": meta}
	for _, key := range []string{"awg_params", "params"} {
		if nested, ok := meta[key].(map[string]any); ok && nested != nil {
			containers[key] = nested
		}
	}
	return containers
}

// The verified remote configuration is the authority for every parameter it
// carries. A repeat install reports the installation as converged, and the
// install handler persists the record it leaves behind while backend attachment
// and reachability checks read that record back, so parameters carried over
// from an earlier installation would be reported and consumed as the
// installation actually being served.
//
// The case is real: the record survives a container rebuild and an operator's
// configuration save, and the wire parameters are regenerated whenever a new
// installation is created. The repeat must therefore replace every parameter
// the saved configuration proves with the value it proves, drop a parameter the
// configuration does not carry at all, and preserve the material the
// configuration cannot carry: the client-only CPS blobs I1-I5 and the
// client-side content padding, which never appear in a server configuration.
func TestAWGConvergedInstallRepeatRefreshesVerifiedParameters(t *testing.T) {
	cases := []struct {
		name string
		// params describe the installation the fixture converges on.
		params map[string]any
		// stale seeds a value under a metadata spelling, together with the key
		// of the parsed saved configuration that spelling must end up equal to.
		stale []struct {
			spelling     string
			verifiedKey  string
			absentRemote bool
		}
		// dropped lists spellings the verified configuration does not carry, so
		// the refreshed record must not keep them at any level.
		dropped []string
	}{
		{
			name:   "header_protection_enabled",
			params: map[string]any{"port": "51820", "awg_profile": "standard"},
			stale: []struct {
				spelling     string
				verifiedKey  string
				absentRemote bool
			}{
				{"mtu", "mtu", false},
				{"Jc", "junk_packet_count", false},
				{"junk_packet_count", "junk_packet_count", false},
				{"S1", "init_packet_junk_size", false},
				{"init_packet_junk_size", "init_packet_junk_size", false},
				{"H1", "init_packet_magic_header", false},
				{"HeaderProtectionKey", "header_protection_key", false},
				{"header_protection_key", "header_protection_key", false},
				{"random_trailers", "random_trailers", false},
			},
		},
		{
			name:   "header_protection_disabled",
			params: map[string]any{"port": "51820", "awg_profile": "standard", "awg_header_protection": false},
			stale: []struct {
				spelling     string
				verifiedKey  string
				absentRemote bool
			}{
				{"HeaderProtectionKey", "", true},
				{"header_protection_key", "", true},
				{"random_trailers", "", true},
			},
			dropped: []string{"HeaderProtectionKey", "header_protection_key", "random_trailers"},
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
			// Client-only material the panel relies on, captured before the
			// repeat so the refresh cannot silently discard it. Only I1 is
			// populated for a single mimicry protocol; the other slots are
			// still part of the stored record and must survive unchanged.
			clientOnly := make(map[string]string, 8)
			for _, key := range []string{"i1", "i2", "i3", "i4", "i5", "dns1", "subnet_ip", "content_padding_addition"} {
				value, _ := meta[key].(string)
				required := key == "i1" || key == "dns1" || key == "subnet_ip"
				if required && value == "" {
					t.Fatalf("fixture: the published record carries no %s to preserve", key)
				}
				clientOnly[key] = value
			}

			for _, stale := range tc.stale {
				for name, container := range awgRecordContainers(meta) {
					container[stale.spelling] = "stale-" + name
				}
			}
			before := len(h.commands)

			if err := mgr.Install(context.Background(), server, tc.params); err != nil {
				t.Fatalf("converged repeat with a stale record reported failure: %v", err)
			}

			meta, ok = server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatal("the converged repeat lost the AWG record")
			}
			containers := awgRecordContainers(meta)
			for _, stale := range tc.stale {
				if stale.absentRemote {
					continue
				}
				want := verified[stale.verifiedKey]
				if want == "" {
					t.Fatalf("fixture: the installed configuration carries no %s", stale.verifiedKey)
				}
				for name, container := range containers {
					if got, _ := container[stale.spelling].(string); got != want {
						t.Errorf("%s %q = %q, want the verified value %q", name, stale.spelling, got, want)
					}
				}
			}
			// Every parameter the saved configuration proves, not only the ones
			// seeded stale here, must describe the installation being served.
			// The list is the parameter spelling the record carries: the saved
			// configuration also holds the interface private key and address,
			// which are identity and addressing rather than obfuscation.
			recorded := []string{
				"port", "mtu",
				"junk_packet_count", "junk_packet_min_size", "junk_packet_max_size",
				"init_packet_junk_size", "response_packet_junk_size",
				"cookie_reply_packet_junk_size", "transport_packet_junk_size",
				"init_packet_magic_header", "response_packet_magic_header",
				"underload_packet_magic_header", "transport_packet_magic_header",
				"header_protection_key", "random_trailers", "disable_cookies",
			}
			for _, key := range recorded {
				want, carried := verified[key]
				if !carried {
					continue
				}
				for name, container := range containers {
					if got, _ := container[key].(string); got != want {
						t.Errorf("%s %q = %q, want the verified value %q", name, key, got, want)
					}
				}
			}
			for _, key := range tc.dropped {
				for name, container := range containers {
					if got, present := container[key]; present {
						t.Errorf("%s %q = %v survived although the saved configuration does not carry it", name, key, got)
					}
				}
			}
			// The client-only material cannot come from the saved configuration,
			// so it is the one thing the refresh must not overwrite or drop.
			for _, key := range []string{"i1", "i2", "i3", "i4", "i5", "content_padding_addition", "dns1", "subnet_ip"} {
				if got, _ := meta[key].(string); got != clientOnly[key] {
					t.Errorf("client-only %q = %q, want the preserved %q", key, got, clientOnly[key])
				}
			}
			if h.config != installed {
				t.Fatal("converged repeat replaced the saved configuration while refreshing the record")
			}
			if server.Protocols["other"] != "retained" {
				t.Error("converged repeat changed an unrelated protocol record")
			}
			awgAssertNoForbiddenCommands(t, awgCommandsSince(h, before))
		})
	}
}
