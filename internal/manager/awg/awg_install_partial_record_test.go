package awg_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// statusArtifactPSK is a well-formed 32-byte preshared key: the shape the
// installer writes to the container's wireguard_psk.key artifact and the status
// writer copies into the server record. Client configuration reads it from that
// artifact, so it is live material, not filler.
const statusArtifactPSK = "cG9ydGFsLXN0YXR1cy1wc2stYXJ0aWZhY3QtMDAwMDE="

// peerIPCEndpoint is the endpoint the device under test dials. The device is
// never brought up for traffic: this test reads the configuration the pinned
// engine actually holds.
const peerIPCEndpoint = "198.51.100.71:51999"

// The record a server check leaves behind is not necessarily a complete one.
//
// The status writer (handlers.syncDiscoveredProtocols) persists an installed
// marker with the identity it discovered. When its separate saved-configuration
// read fails it writes the flat marker alone: installed, the listen port, the
// public key, the peer count and — read from the container's own key artifact —
// the server preshared key. Records written before the nested maps existed are
// flat in the same way and can also carry the client-only material no saved
// configuration contains.
//
// A later permitted Hosting retry adopts the working installation that marker
// describes. Backend attachment, device rendering, client content-padding and
// reachability select the nested awg_params container (then params) and nothing
// else, so an adoption that only refreshes the containers a record already has
// leaves the verified header-protection key and header sizes in the flat map,
// where the device does not look. The install then reports success while the
// resumed device renders default headers without header protection.
//
// The record and the effective parameter map hold different facts, and the
// preshared key is where they differ. The record's own scope carries the
// server's preshared key artifact, which client configuration reads; the
// managed portal data peer is registered on the server with a caller-supplied
// public key and no preshared key, so the device that dials it must not render
// one — renderAWGPeerConfig emits the IPC preshared_key field and the engine
// mixes it into the handshake, which the PSK-less registration cannot answer.
// An adoption that copies every flat entry into the effective map therefore
// breaks the data peer of an otherwise verified installation.
//
// This is the regression for both cases: the partial record the status writer
// leaves (with and without the preshared key artifact, and with the artifact
// under a separator spelling a restored legacy map uses), the real
// preserved-adoption install path, a real SQLite round trip, and assertions
// resolved from the reloaded row through the parameter table the consumers
// share and through the real IPC renderer the device is configured with.
func TestPreservedAdoptionFromFlatStatusRecordPublishesConsumerParameters(t *testing.T) {
	arms := []struct {
		name string
		// statusKey is the spelling the record carries the server preshared key
		// under: "psk" as the status writer writes it, and a separator variant
		// as a restored legacy map spells it. Both resolve to the same
		// credential for every reader of the record.
		statusKey string
		statusPSK string
	}{
		{name: "status_psk_artifact", statusKey: "psk", statusPSK: statusArtifactPSK},
		{name: "status_psk_artifact_separator_spelling", statusKey: "Preshared-Key", statusPSK: statusArtifactPSK},
		{name: "no_status_psk_artifact"},
	}

	for _, arm := range arms {
		t.Run(arm.name, func(t *testing.T) {
			ctx := context.Background()

			client := awg.NewRework4HostForTest(t, "running")
			verified, _, err := awg.ParseServerConfig(awg.Rework4HostConfig(client))
			if err != nil {
				t.Fatalf("parse the installation's saved configuration: %v", err)
			}
			verifiedHP := verified[health.AWGParamHeaderProtectionKey]
			if verifiedHP == "" {
				t.Fatal("fixture: the saved configuration carries no header-protection key to verify")
			}

			// Client-only material the saved configuration cannot carry. It is
			// what a preserved adoption must not discard, and the device
			// renderer reads it from the same nested container as the wire
			// settings.
			retained := map[string]any{
				"i1":                       "<b 0x2000000c1122334455667788>",
				"i2":                       "<b 0x2000000c99aabbccddeeff00>",
				"content_padding_addition": "16-64",
				"dns1":                     "1.1.1.1",
				"subnet_ip":                "10.8.1.1",
				"clients_count":            3,
			}
			// The flat marker exactly as the status writer persists it: the
			// fields it always sets, the preshared key artifact it reads
			// separately, plus whatever the record already retained.
			partial := map[string]any{
				"installed":  true,
				"port":       "51999",
				"public_key": "public-key-from-a-failed-config-read",
			}
			for key, value := range retained {
				partial[key] = value
			}
			if arm.statusPSK != "" {
				partial[arm.statusKey] = arm.statusPSK
			}

			server := &models.Server{
				Name:      "partial-status-record",
				Host:      "198.51.100.71",
				SSHUser:   "root",
				SSHPort:   22,
				Protocols: map[string]any{"awg": partial, "vless": "retained-protocol"},
			}

			mgr := awg.NewPreservedAdoptionManagerForTest(client)
			if err := mgr.Install(ctx, server, map[string]any{"preserve_containers": true}); err != nil {
				t.Fatalf("preserved adoption of the working installation: %v", err)
			}

			// The install handler persists the record it leaves behind; reload
			// it the way every consumer obtains it.
			db, err := database.Open(":memory:", "")
			if err != nil {
				t.Fatalf("open test database: %v", err)
			}
			defer func() { _ = db.Close() }()
			id, err := db.CreateServer(ctx, server)
			if err != nil {
				t.Fatalf("persist the adopted server: %v", err)
			}
			if err := db.UpdateServerProtocols(ctx, id, server.Protocols); err != nil {
				t.Fatalf("persist the adopted protocols: %v", err)
			}
			reloaded, err := db.GetServerByID(ctx, id)
			if err != nil || reloaded == nil {
				t.Fatalf("reload the adopted server: %v", err)
			}

			meta, ok := reloaded.Protocols["awg"].(map[string]any)
			if !ok {
				t.Fatalf("reloaded record is %T, want map[string]any", reloaded.Protocols["awg"])
			}
			// This is the exact object vpn.resolveServerAWGParams,
			// vpn.restoreBackendDevices, vpn.resolveBackendCredentials,
			// vpn.contentPaddingFromServer and vpn/tunnel paramsFromBackendServer
			// read.
			params, ok := meta["awg_params"].(map[string]any)
			if !ok || params == nil {
				t.Fatalf("adopted record carries no awg_params container, so backend attachment and the device renderer cannot read the verified wire settings; record keys: %v", recordKeys(meta))
			}

			// The record's own scope keeps the status artifacts it held: the
			// boundary is about where a credential is effective, not about
			// deleting what the status writer reported.
			if arm.statusPSK != "" {
				if got := fmt.Sprint(meta[arm.statusKey]); got != arm.statusPSK {
					t.Errorf("record[%q] = %q, want the status writer's artifact %q kept in the record's own scope", arm.statusKey, got, arm.statusPSK)
				}
			}

			// The effective parameter map must not carry the artifact at all,
			// under any spelling: this is the fact the managed peer contradicts.
			for key, value := range params {
				if arm.statusPSK != "" && fmt.Sprint(value) == arm.statusPSK {
					t.Errorf("awg_params[%q] = %q is the server's status preshared key artifact; the managed portal peer is registered without a preshared key, so promoting it here renders a credential the server cannot answer", key, fmt.Sprint(value))
				}
			}

			// Verified wire settings are readable from that container, through
			// the parameter table the device renderer resolves them with.
			for _, param := range []string{
				health.AWGParamHeaderProtectionKey,
				health.AWGParamInitMagicHeader,
				health.AWGParamResponseMagicHeader,
				health.AWGParamUnderloadMagicHeader,
				health.AWGParamTransportMagicHeader,
				health.AWGParamInitPacketJunkSize,
				health.AWGParamResponsePacketJunkSize,
			} {
				want, present := verified[param]
				if !present || want == "" {
					continue
				}
				if got := fmt.Sprint(params[param]); got != want {
					t.Errorf("awg_params[%q] = %q, want the verified %q", param, got, want)
				}
			}

			// The same values resolved by the helpers the reachability and
			// qualification paths use, so this is not a spelling coincidence in
			// one canonical key. The saved configuration states magic headers as
			// ranges (AWG 3.1), so the comparison is against the parsed range
			// rather than its lower bound.
			if got := health.ExtractHeaderProtectionKey(params); got != verifiedHP {
				t.Errorf("ExtractHeaderProtectionKey(awg_params) = %q, want the verified %q", got, verifiedHP)
			}
			h1, h2, s1, s2, explicit := health.ExtractAWGExplicitRanges(params)
			if !explicit {
				t.Error("adopted awg_params states no explicit obfuscation parameters")
			}
			for _, wire := range []struct {
				name string
				got  models.HeaderRange
				key  string
			}{
				{"H1", h1, health.AWGParamInitMagicHeader},
				{"H2", h2, health.AWGParamResponseMagicHeader},
			} {
				want, err := models.ParseHeaderRange(verified[wire.key])
				if err != nil {
					t.Fatalf("fixture: verified %s is not a header range: %q", wire.name, verified[wire.key])
				}
				if wire.got != want {
					t.Errorf("%s resolved from awg_params = %v, want the verified %v", wire.name, wire.got, want)
				}
			}
			for _, wire := range []struct {
				name string
				got  int
				key  string
			}{
				{"S1", s1, health.AWGParamInitPacketJunkSize},
				{"S2", s2, health.AWGParamResponsePacketJunkSize},
			} {
				want, err := strconv.Atoi(verified[wire.key])
				if err != nil {
					t.Fatalf("fixture: verified %s is not a number: %q", wire.name, verified[wire.key])
				}
				if wire.got != want {
					t.Errorf("%s resolved from awg_params = %d, want the verified %d", wire.name, wire.got, want)
				}
			}

			// The delivered map, through the renderer the device is actually
			// configured with: the wire settings above reach the IPC config and
			// no managed-peer preshared key does.
			assertManagedPeerIPCConfig(t, verified, params)

			// Client-only material survives, in the record and in the container
			// the consumers read.
			for key, want := range retained {
				if got := fmt.Sprint(params[key]); got != fmt.Sprint(want) {
					t.Errorf("awg_params[%q] = %q, want the retained %q", key, got, want)
				}
				if got := fmt.Sprint(meta[key]); got != fmt.Sprint(want) {
					t.Errorf("record[%q] = %q, want the retained %q", key, got, want)
				}
			}

			// The adopted identity is the installation's, not the marker's
			// guess, and unrelated protocols survive the round trip.
			if got := fmt.Sprint(meta["public_key"]); got == "" || got == "public-key-from-a-failed-config-read" {
				t.Errorf("adopted public_key = %q, want the verified installation identity", got)
			}
			if got := fmt.Sprint(reloaded.Protocols["vless"]); got != "retained-protocol" {
				t.Errorf("unrelated protocol = %q, want it retained", got)
			}
		})
	}
}

// assertManagedPeerIPCConfig configures a device with the delivered parameter
// map through the production constructor — the same buildAWGIPCConfig the data
// plane device is configured with — and reads back the configuration the pinned
// engine actually holds. It asserts the wire settings the adoption verified
// reach the device and that the managed peer holds no preshared key.
//
// The absence assertion is paired with a positive control on the same path: the
// identical map with the artifact injected must make the engine hold exactly
// that key. Without that control an engine dump that omitted the field for some
// unrelated reason would make the absence assertion meaningless.
func assertManagedPeerIPCConfig(t *testing.T, verified map[string]string, delivered map[string]any) {
	t.Helper()

	ipc := managedPeerDeviceIPC(t, "awg-peer-check", delivered)
	lines := ipcConfigLines(ipc)

	// Header protection reaches the device: its base64 spelling is the wire
	// value, and the engine holds the same 32 bytes.
	wantHPHex, err := base64Hex(verified[health.AWGParamHeaderProtectionKey])
	if err != nil {
		t.Fatalf("fixture: verified header-protection key is not a 32-byte base64 value: %v", err)
	}
	if got := lines["header_protection_key"]; got != wantHPHex {
		t.Errorf("device holds header_protection_key=%q, want the verified %q", got, wantHPHex)
	}

	// Header sizes and magic headers, as the engine holds them. The pinned
	// engine omits a field whose value is zero, so a verified zero is skipped.
	for _, wire := range []struct{ field, key string }{
		{"s1", health.AWGParamInitPacketJunkSize},
		{"s2", health.AWGParamResponsePacketJunkSize},
		{"h1", health.AWGParamInitMagicHeader},
		{"h2", health.AWGParamResponseMagicHeader},
	} {
		want, present := verified[wire.key]
		if !present || want == "" || want == "0" {
			continue
		}
		if got := lines[wire.field]; got != want {
			t.Errorf("device holds %s=%q, want the verified %q (dump:\n%s)", wire.field, got, want, ipc)
		}
	}

	// The pinned engine always reports the peer's preshared key, as an all-zero
	// key when the peer has none, so an all-zero value is this device stating
	// that it will run the handshake without one.
	const zeroKey = "0000000000000000000000000000000000000000000000000000000000000000"
	got, present := lines["preshared_key"]
	if !present {
		t.Fatalf("the device dump carries no preshared_key line for the peer, so it cannot show the peer contract; dump:\n%s", ipc)
	}
	if got != zeroKey {
		t.Errorf("the managed data peer's device holds preshared_key=%q; the server registers that peer with a caller-supplied public key and no preshared key, so the handshake it derives cannot match", got)
	}

	// Positive control: this same path does apply a preshared key when the map
	// carries one, so the assertion above is not vacuous.
	injected := make(map[string]any, len(delivered)+1)
	for key, value := range delivered {
		injected[key] = value
	}
	injected["psk"] = statusArtifactPSK
	control := ipcConfigLines(managedPeerDeviceIPC(t, "awg-peer-ctl", injected))
	wantPSKHex, err := base64Hex(statusArtifactPSK)
	if err != nil {
		t.Fatalf("oracle control: fixture preshared key is not 32-byte base64: %v", err)
	}
	if got := control["preshared_key"]; got != wantPSKHex {
		t.Fatalf("oracle control: a device configured from a map carrying the preshared key holds preshared_key=%q, want %q, so the absence assertion proves nothing", got, wantPSKHex)
	}
}

// managedPeerDeviceIPC builds the production data-plane device over the given
// parameter map and returns the configuration the pinned engine holds.
func managedPeerDeviceIPC(t *testing.T, name string, params map[string]any) string {
	t.Helper()
	privateKey, _, err := awg.GenerateWGKeypair()
	if err != nil {
		t.Fatalf("generate the device identity: %v", err)
	}
	// The peer is a different party, as it is in production: the device's
	// private key belongs to the portal and the public key is the server's.
	// Reusing one keypair would make the peer this device's own identity, which
	// the engine deliberately ignores.
	_, peerPublicKey, err := awg.GenerateWGKeypair()
	if err != nil {
		t.Fatalf("generate the peer identity: %v", err)
	}
	dev, err := tunnel.NewAWGClientDevice(name, peerIPCEndpoint, privateKey, peerPublicKey, 1280, params)
	if err != nil {
		t.Fatalf("configure the data-plane device from the delivered parameters: %v", err)
	}
	defer func() { _ = dev.Close() }()
	ipc, err := dev.DeviceIPC()
	if err != nil {
		t.Fatalf("read the configured device: %v", err)
	}
	return ipc
}

// base64Hex converts a base64 key to the lowercase hex spelling the IPC
// configuration carries, failing unless it decodes to exactly 32 bytes.
func base64Hex(key string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("decoded %d bytes, want 32", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

// ipcConfigLines splits a device IPC configuration into its key/value lines.
func ipcConfigLines(config string) map[string]string {
	lines := make(map[string]string)
	for _, line := range strings.Split(config, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		lines[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return lines
}

func recordKeys(meta map[string]any) []string {
	keys := make([]string, 0, len(meta))
	for key := range meta {
		keys = append(keys, key)
	}
	return keys
}
