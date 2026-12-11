package awg

import (
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// A stored AWG record keeps the server's preshared key artifact in its own flat
// scope: the status writer reads it from the container's wireguard_psk.key and
// client configuration uses it. The effective parameter map is a different
// record scope — what the portal's managed data peer is dialled with — and that
// peer is registered on the server with a caller-supplied public key and no
// preshared key.
//
// This pins the boundary where the decision is made, for every record shape the
// metadata normalizer can meet: a flat status marker (the container's saved
// configuration was unreadable when it was written), a canonical container a
// build that promoted the artifact left behind, and a legacy params container
// that a restore or an operator's settings map can carry. In none of them may a
// peer preshared key reach the effective map, while verified wire values, the
// intended client-only material and the record's own artifact all survive.
func TestKeepAWGMetadataKeepsThePeerCredentialOutOfEffectiveParameters(t *testing.T) {
	const statusPSK = "cG9ydGFsLXN0YXR1cy1wc2stYXJ0aWZhY3QtMDAwMDE="
	const clientOnly = "<b 0x2000000c1122334455667788>"

	verified := &AWGParams{
		MTU:                       "1320",
		InitPacketJunkSize:        "12",
		ResponsePacketJunkSize:    "13",
		InitPacketMagicHeader:     "100-200",
		ResponsePacketMagicHeader: "300-400",
		HeaderProtectionKey:       "BSX9ZtdoVp6sTwS+ziidJqp/aBjHrp1+xSOzc3+Z36Y=",
		RandomTrailers:            "on",
		DisableCookies:            "on",
	}

	cases := []struct {
		name string
		meta map[string]any
		// recordKeepsArtifact reports whether the artifact was in the record's
		// own flat scope, which no normalizer may empty.
		recordKeepsArtifact bool
	}{
		{
			name: "flat_status_marker_carrying_the_artifact",
			meta: map[string]any{
				"installed":  true,
				"port":       "51999",
				"public_key": "stale-public-key",
				"psk":        statusPSK,
				"i1":         clientOnly,
			},
			recordKeepsArtifact: true,
		},
		{
			name: "canonical_container_already_holding_the_artifact",
			meta: map[string]any{
				"installed":  true,
				"port":       "51999",
				"public_key": "stale-public-key",
				"awg_params": map[string]any{
					"psk":                   statusPSK,
					"header_protection_key": "stale-header-protection-key",
					"i1":                    clientOnly,
				},
			},
		},
		{
			name: "legacy_params_container_holding_a_spelling_variant",
			meta: map[string]any{
				"installed":  true,
				"port":       "51999",
				"public_key": "stale-public-key",
				"params": map[string]any{
					"Preshared-Key":         statusPSK,
					"header_protection_key": "stale-header-protection-key",
					"i1":                    clientOnly,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &models.Server{Name: "adopted", Protocols: map[string]any{"awg": tc.meta}}
			keepAWGMetadataForInstallation(server, &awgExistingInstallation{
				PublicKey: "verified-public-key",
				Port:      "51999",
				Params:    verified,
			})

			record, ok := server.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatalf("the refresh left no AWG record: %T", server.Protocols["awg"])
			}
			params, ok := record["awg_params"].(map[string]any)
			if !ok || params == nil {
				t.Fatalf("the refresh left no canonical parameter container; record keys: %v", mapKeys(record))
			}

			// No effective map may carry the artifact, under any spelling: the
			// value scan is spelling-independent, the key scan is the renderer's
			// own resolution set.
			for _, container := range []struct {
				name     string
				contents map[string]any
			}{
				{"awg_params", params},
				{"params", nestedOrNil(record["params"])},
			} {
				for key, value := range container.contents {
					if fmt.Sprint(value) == statusPSK {
						t.Errorf("%s[%q] still carries the status preshared key artifact; the managed data peer is registered without one", container.name, key)
					}
					if health.IsAWGPeerPresharedKey(key) {
						t.Errorf("%s[%q] is a spelling the device renderer resolves as the peer preshared key", container.name, key)
					}
				}
			}

			// Verified wire values reach the container the consumers read.
			for _, wire := range []struct {
				key  string
				want string
			}{
				{health.AWGParamHeaderProtectionKey, verified.HeaderProtectionKey},
				{health.AWGParamInitPacketJunkSize, verified.InitPacketJunkSize},
				{health.AWGParamResponsePacketJunkSize, verified.ResponsePacketJunkSize},
				{health.AWGParamInitMagicHeader, verified.InitPacketMagicHeader},
				{health.AWGParamRandomTrailers, verified.RandomTrailers},
			} {
				if got := fmt.Sprint(params[wire.key]); got != wire.want {
					t.Errorf("awg_params[%q] = %q, want the verified %q", wire.key, got, wire.want)
				}
			}

			// Client-only material the saved configuration cannot carry is not
			// collateral damage of the boundary.
			if got := fmt.Sprint(params["i1"]); got != clientOnly {
				t.Errorf("awg_params[i1] = %q, want the retained %q", got, clientOnly)
			}

			// The record's own scope keeps what the status writer put there, and
			// the adopted identity is the installation's.
			if tc.recordKeepsArtifact {
				if got := fmt.Sprint(record["psk"]); got != statusPSK {
					t.Errorf("record[psk] = %q, want the status writer's artifact %q kept in the record's own scope", got, statusPSK)
				}
			}
			if got := fmt.Sprint(record["public_key"]); got != "verified-public-key" {
				t.Errorf("record[public_key] = %q, want the verified installation identity", got)
			}
		})
	}
}

func nestedOrNil(value any) map[string]any {
	nested, _ := value.(map[string]any)
	return nested
}

func mapKeys(record map[string]any) []string {
	keys := make([]string, 0, len(record))
	for key := range record {
		keys = append(keys, key)
	}
	return keys
}
