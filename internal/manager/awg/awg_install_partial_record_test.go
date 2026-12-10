package awg_test

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The record a server check leaves behind is not necessarily a complete one.
//
// The status writer (handlers.syncDiscoveredProtocols) persists an installed
// marker with the identity it discovered. When its separate saved-configuration
// read fails it writes the flat marker alone: installed, the listen port, the
// public key and the peer count, with no awg_params/params object. Records
// written before the nested maps existed are flat in the same way and can also
// carry the client-only material no saved configuration contains.
//
// A later permitted Hosting retry adopts the working installation that marker
// describes. Backend attachment, device rendering, client content-padding and
// reachability select the nested awg_params container (then params) and nothing
// else, so an adoption that only refreshes the containers a record already has
// leaves the verified header-protection key and header sizes in the flat map,
// where the device does not look. The install then reports success while the
// resumed device renders default headers without header protection.
//
// This is the regression for that case: the partial record the status writer
// leaves, the real preserved-adoption install path, a real SQLite round trip,
// and assertions resolved from the reloaded row through the parameter table the
// consumers and the device renderer share.
func TestPreservedAdoptionFromFlatStatusRecordPublishesConsumerParameters(t *testing.T) {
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

	// Client-only material the saved configuration cannot carry. It is what a
	// preserved adoption must not discard, and the device renderer reads it
	// from the same nested container as the wire settings.
	retained := map[string]any{
		"i1":                       "<b 0x2000000c1122334455667788>",
		"i2":                       "<b 0x2000000c99aabbccddeeff00>",
		"content_padding_addition": "16-64",
		"dns1":                     "1.1.1.1",
		"subnet_ip":                "10.8.1.1",
		"clients_count":            3,
		"psk":                      "retainedPresharedKey000000000000000000000=",
	}
	// The flat marker exactly as the status writer persists it: the fields it
	// always sets, plus whatever the record already retained.
	partial := map[string]any{
		"installed":  true,
		"port":       "51999",
		"public_key": "public-key-from-a-failed-config-read",
	}
	for key, value := range retained {
		partial[key] = value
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

	// The install handler persists the record it leaves behind; reload it the
	// way every consumer obtains it.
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
	// vpn.contentPaddingFromServer and vpn/tunnel paramsFromBackendServer read.
	params, ok := meta["awg_params"].(map[string]any)
	if !ok || params == nil {
		t.Fatalf("adopted record carries no awg_params container, so backend attachment and the device renderer cannot read the verified wire settings; record keys: %v", recordKeys(meta))
	}

	// Verified wire settings are readable from that container, through the
	// parameter table the device renderer resolves them with.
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

	// The same values resolved by the helpers the reachability and qualification
	// paths use, so this is not a spelling coincidence in one canonical key. The
	// saved configuration states magic headers as ranges (AWG 3.1), so the
	// comparison is against the parsed range rather than its lower bound.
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

	// Client-only material survives, in the record and in the container the
	// consumers read.
	for key, want := range retained {
		if got := fmt.Sprint(params[key]); got != fmt.Sprint(want) {
			t.Errorf("awg_params[%q] = %q, want the retained %q", key, got, want)
		}
		if got := fmt.Sprint(meta[key]); got != fmt.Sprint(want) {
			t.Errorf("record[%q] = %q, want the retained %q", key, got, want)
		}
	}

	// The adopted identity is the installation's, not the marker's guess, and
	// unrelated protocols survive the round trip.
	if got := fmt.Sprint(meta["public_key"]); got == "" || got == "public-key-from-a-failed-config-read" {
		t.Errorf("adopted public_key = %q, want the verified installation identity", got)
	}
	if got := fmt.Sprint(reloaded.Protocols["vless"]); got != "retained-protocol" {
		t.Errorf("unrelated protocol = %q, want it retained", got)
	}
}

func recordKeys(meta map[string]any) []string {
	keys := make([]string, 0, len(meta))
	for key := range meta {
		keys = append(keys, key)
	}
	return keys
}
