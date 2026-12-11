package awg

import (
	"context"
	"strings"
	"testing"
)

// peerWriteRecorder counts the remote copies a peer state setter issues while a
// test drives it. "The requested state already holds" has to mean "no remote
// write happened", not merely "the bytes happen to look the same afterwards":
// an append that duplicates a peer section then rewrites the other one is still
// a growing configuration.
type peerWriteRecorder struct {
	configWrites int
	tableWrites  int
}

// recordPeerWrites wraps the mock host's command handler so every config or
// clientsTable copy is counted while the mock still behaves normally.
func recordPeerWrites(client *mockAWGSSHClient) *peerWriteRecorder {
	rec := &peerWriteRecorder{}
	client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "docker cp") {
			switch {
			case strings.Contains(cmd, "_amnz_edit_config"):
				rec.configWrites++
			case strings.Contains(cmd, "_amnz_clients"):
				rec.tableWrites++
			}
		}
		return client.defaultRunSudo(cmd)
	}
	return rec
}

func assertSinglePeerSection(t *testing.T, conf, pubKey string) {
	t.Helper()
	if got := strings.Count(conf, "[Peer]"); got != 1 {
		t.Fatalf("expected exactly one [Peer] section, got %d: %q", got, conf)
	}
	if got := strings.Count(conf, pubKey); got != 1 {
		t.Fatalf("expected the peer public key exactly once, got %d: %q", got, conf)
	}
}

func assertPeerSemanticsPreserved(t *testing.T, conf string) {
	t.Helper()
	if !strings.Contains(conf, "PublicKey = "+testLegacyPeerPubKey) {
		t.Fatalf("peer public key lost: %q", conf)
	}
	if !strings.Contains(conf, "PresharedKey = "+testLegacyPeerPSK) {
		t.Fatalf("peer preshared key lost: %q", conf)
	}
	if !strings.Contains(conf, "AllowedIPs = "+testLegacyPeerIP+"/32") {
		t.Fatalf("peer allowed IPs lost: %q", conf)
	}
}

// AWG-14: re-enabling an already enabled client used to append a second [Peer]
// section for the same PublicKey. The requested state already holds, so the
// configuration must stay byte-identical and no remote write may be issued.
func TestToggleClientRepeatEnableLeavesPeerConfigurationUntouched(t *testing.T) {
	client, mgr, server := newLegacyServerMock(testLegacyPeerSec, defaultLegacyClients())
	rec := recordPeerWrites(client)
	ctx := context.Background()

	before := string(client.files[legacyConfigPath])
	beforeTable := string(client.files[clientsTablePath])

	for i := 0; i < 2; i++ {
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
			t.Fatalf("ToggleClient(enable) attempt %d failed: %v", i+1, err)
		}
	}

	after := string(client.files[legacyConfigPath])
	if after != before {
		t.Fatalf("repeat enable rewrote the peer configuration\nbefore:\n%s\nafter:\n%s", before, after)
	}
	assertSinglePeerSection(t, after, testLegacyPeerPubKey)
	assertPeerSemanticsPreserved(t, after)
	if rec.configWrites != 0 {
		t.Fatalf("repeat enable issued %d remote configuration writes, want 0", rec.configWrites)
	}
	if got := string(client.files[clientsTablePath]); got != beforeTable {
		t.Fatalf("repeat enable rewrote the clients table\nbefore:\n%s\nafter:\n%s", beforeTable, got)
	}
}

// AWG-14: the acceptance sequence enable, disable, enable, driven from an
// already enabled client, must converge on one stable peer section and keep
// converging when the cycle is repeated.
func TestToggleClientEnableDisableEnableConverges(t *testing.T) {
	client, mgr, server := newLegacyServerMock(testLegacyPeerSec, defaultLegacyClients())
	ctx := context.Background()

	converged := string(client.files[legacyConfigPath])
	assertSinglePeerSection(t, converged, testLegacyPeerPubKey)

	// enable on an enabled client: the requested state already holds.
	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("ToggleClient(enable) failed: %v", err)
	}
	if got := string(client.files[legacyConfigPath]); got != converged {
		t.Fatalf("enable changed an already converged configuration\nwant:\n%s\ngot:\n%s", converged, got)
	}

	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
		t.Fatalf("ToggleClient(disable) failed: %v", err)
	}
	if disabled := string(client.files[legacyConfigPath]); strings.Contains(disabled, testLegacyPeerPubKey) {
		t.Fatalf("disable left the peer in the configuration: %q", disabled)
	}

	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("ToggleClient(enable) after disable failed: %v", err)
	}
	enabledOnce := string(client.files[legacyConfigPath])
	assertSinglePeerSection(t, enabledOnce, testLegacyPeerPubKey)
	assertPeerSemanticsPreserved(t, enabledOnce)

	for cycle := 0; cycle < 2; cycle++ {
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
			t.Fatalf("cycle %d disable failed: %v", cycle+1, err)
		}
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
			t.Fatalf("cycle %d enable failed: %v", cycle+1, err)
		}
		if got := string(client.files[legacyConfigPath]); got != enabledOnce {
			t.Fatalf("cycle %d did not converge on the stable enabled configuration\nwant:\n%s\ngot:\n%s", cycle+1, enabledOnce, got)
		}
	}
	assertSinglePeerSection(t, string(client.files[legacyConfigPath]), testLegacyPeerPubKey)
}

// AWG-15: EditClient reaches the same setter. A peer section that is already
// live while the clients table records the client as disabled must be adopted
// as-is (the table is repaired), not appended a second time.
func TestEditClientEnableConvergesWhenPeerAlreadyPresent(t *testing.T) {
	clients := defaultLegacyClients()
	clients[0].UserData.Enabled = false
	client, mgr, server := newLegacyServerMock(testLegacyPeerSec, clients)
	rec := recordPeerWrites(client)
	ctx := context.Background()

	before := string(client.files[legacyConfigPath])

	if err := mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"enabled": true}); err != nil {
		t.Fatalf("EditClient(enabled=true) failed: %v", err)
	}

	after := string(client.files[legacyConfigPath])
	if after != before {
		t.Fatalf("enabling a client whose peer is already live rewrote the configuration\nbefore:\n%s\nafter:\n%s", before, after)
	}
	assertSinglePeerSection(t, after, testLegacyPeerPubKey)
	assertPeerSemanticsPreserved(t, after)
	if rec.configWrites != 0 {
		t.Fatalf("enabling an already live peer issued %d configuration writes, want 0", rec.configWrites)
	}

	table, err := ParseClientsTable(string(client.files[clientsTablePath]))
	if err != nil {
		t.Fatalf("failed to parse clients table: %v", err)
	}
	if len(table) != 1 || !table[0].UserData.Enabled {
		t.Fatalf("expected the clients table to record the client as enabled, got: %+v", table)
	}
}

// A peer section may carry fields this panel never renders (a hand-added
// Endpoint or keepalive, or another client-only directive). Comparing current
// state must preserve them instead of re-rendering the section from the table.
func TestToggleClientRepeatEnablePreservesPeerOnlyFields(t *testing.T) {
	peerWithExtras := "\n[Peer]\nPublicKey = " + testLegacyPeerPubKey +
		"\nPresharedKey = " + testLegacyPeerPSK +
		"\nAllowedIPs = " + testLegacyPeerIP + "/32" +
		"\nEndpoint = 198.51.100.11:55424\nPersistentKeepalive = 25\n"
	client, mgr, server := newLegacyServerMock(peerWithExtras, defaultLegacyClients())
	ctx := context.Background()

	before := string(client.files[legacyConfigPath])
	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("ToggleClient(enable) failed: %v", err)
	}

	after := string(client.files[legacyConfigPath])
	if after != before {
		t.Fatalf("repeat enable rewrote a peer section that already held the requested state\nbefore:\n%s\nafter:\n%s", before, after)
	}
	for _, field := range []string{"Endpoint = 198.51.100.11:55424", "PersistentKeepalive = 25"} {
		if !strings.Contains(after, field) {
			t.Fatalf("peer-only field %q was lost: %q", field, after)
		}
	}
	assertSinglePeerSection(t, after, testLegacyPeerPubKey)
}

// Control in the opposite direction: the requested state genuinely differs, so
// the peer is still installed exactly once. This separates "converges" from
// "never writes".
func TestToggleClientEnableInstallsMissingPeerOnce(t *testing.T) {
	client, mgr, server := newLegacyServerMock("", defaultLegacyClients())
	rec := recordPeerWrites(client)
	ctx := context.Background()

	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("ToggleClient(enable) failed on a config that lacks the peer: %v", err)
	}
	installed := string(client.files[legacyConfigPath])
	assertSinglePeerSection(t, installed, testLegacyPeerPubKey)
	assertPeerSemanticsPreserved(t, installed)
	if rec.configWrites != 1 {
		t.Fatalf("installing a missing peer issued %d configuration writes, want 1", rec.configWrites)
	}

	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("second ToggleClient(enable) failed: %v", err)
	}
	if got := string(client.files[legacyConfigPath]); got != installed {
		t.Fatalf("repeat enable rewrote the converged configuration\nwant:\n%s\ngot:\n%s", installed, got)
	}
	if rec.configWrites != 1 {
		t.Fatalf("repeat enable added %d configuration writes, want 0: %q", rec.configWrites, string(client.files[legacyConfigPath]))
	}
}
