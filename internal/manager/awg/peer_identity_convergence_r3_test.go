package awg

import (
	"context"
	"strings"
	"testing"
)

// pinnedPeerKeys restates the pinned parser's peer identity independently of the
// package's own helpers: a '#' starts a comment, every whitespace character is
// dropped, and each PublicKey= assignment overwrites the previous one, so the
// last non-empty assignment in a [Peer] section is that peer's key. Counting
// effective keys through the implementation would prove nothing about identity,
// so this reference is written separately and only for these regressions.
func pinnedPeerKeys(conf string) []string {
	var keys []string
	current := -1
	for _, raw := range strings.Split(conf, "\n") {
		line := raw
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\v', '\f':
				return -1
			}
			return r
		}, line)
		switch strings.ToLower(line) {
		case "[peer]":
			keys = append(keys, "")
			current = len(keys) - 1
			continue
		case "[interface]":
			current = -1
			continue
		}
		if current < 0 {
			continue
		}
		if value, ok := strings.CutPrefix(line, "PublicKey="); ok && value != "" {
			keys[current] = value
		}
	}
	return keys
}

func countPinnedKey(conf, want string) int {
	n := 0
	for _, key := range pinnedPeerKeys(conf) {
		if key == want {
			n++
		}
	}
	return n
}

// F1045-S1-01R, disable arm: a peer-only raw save legitimately leaves saved
// state and the recorded flag at "disabled" while the running interface holds
// the peer. An explicit disable copies a correct file but its checked sync
// fails, so the retry finds saved state and flag already agreeing. Matching
// saved state and flag are not proof of runtime convergence: the retry must
// observe the running interface and re-apply the unchanged file.
func TestPeerSetterRetryWithMatchingFlagConvergesRuntime(t *testing.T) {
	ctx := context.Background()

	t.Run("disable", func(t *testing.T) {
		host, mgr, server := newApplyFailHost(t, "", false, false)
		neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
		raw := grammarInterfaceConfig() + testLegacyPeerSec + neighbour
		if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
			t.Fatalf("raw configuration save: %v", err)
		}
		if !host.savedPeer() || !host.peerActive || host.tableEnabled(t) {
			t.Fatalf("precondition: saved=%t runtime=%t flag=%t", host.savedPeer(), host.peerActive, host.tableEnabled(t))
		}

		host.failSync = true
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err == nil || !strings.Contains(err.Error(), "fixture: transient apply failure") {
			t.Fatalf("first attempt must report the checked apply failure, got %v", err)
		}
		if host.savedPeer() || !host.peerActive || host.tableEnabled(t) {
			t.Fatalf("failed attempt precondition: saved=%t runtime=%t flag=%t", host.savedPeer(), host.peerActive, host.tableEnabled(t))
		}

		copies := host.copies
		syncs := host.syncAttempts
		host.failSync = false
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
			t.Fatalf("retry returned an error: %v", err)
		}
		after := string(host.client.files[legacyConfigPath])
		if host.peerActive {
			t.Fatal("retry reported success while the running interface still holds the peer")
		}
		if host.copies != copies {
			t.Fatalf("retry rewrote the unchanged saved configuration (%d new copies)", host.copies-copies)
		}
		if host.syncAttempts == syncs {
			t.Fatal("retry claimed convergence without re-applying the running interface")
		}
		if countPinnedKey(after, testLegacyPeerPubKey) != 0 || countPinnedKey(after, grammarNeighbourKey) != 1 {
			t.Fatalf("saved effective membership wrong: %q", after)
		}
		if host.tableEnabled(t) {
			t.Fatal("retry committed enabled=true for a disable")
		}
	})

	t.Run("enable", func(t *testing.T) {
		host, mgr, server := newApplyFailHost(t, testLegacyPeerSec, true, false)
		neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
		// The raw save legitimately leaves saved state and the flag at
		// "enabled" while the interface does not hold the peer (the file it
		// applied did not contain it).
		if err := mgr.WriteConfiguration(ctx, server, grammarInterfaceConfig()+neighbour); err != nil {
			t.Fatalf("raw configuration save: %v", err)
		}
		if host.savedPeer() || host.peerActive || !host.tableEnabled(t) {
			t.Fatalf("precondition: saved=%t runtime=%t flag=%t", host.savedPeer(), host.peerActive, host.tableEnabled(t))
		}

		host.failSync = true
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err == nil || !strings.Contains(err.Error(), "fixture: transient apply failure") {
			t.Fatalf("first attempt must report the checked apply failure, got %v", err)
		}
		if !host.savedPeer() || host.peerActive || !host.tableEnabled(t) {
			t.Fatalf("failed attempt precondition: saved=%t runtime=%t flag=%t", host.savedPeer(), host.peerActive, host.tableEnabled(t))
		}

		copies := host.copies
		syncs := host.syncAttempts
		host.failSync = false
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
			t.Fatalf("retry returned an error: %v", err)
		}
		after := string(host.client.files[legacyConfigPath])
		if !host.peerActive {
			t.Fatal("retry reported success while the running interface still lacks the peer")
		}
		if host.copies != copies {
			t.Fatalf("retry rewrote the unchanged saved configuration (%d new copies)", host.copies-copies)
		}
		if host.syncAttempts == syncs {
			t.Fatal("retry claimed convergence without re-applying the running interface")
		}
		if countPinnedKey(after, testLegacyPeerPubKey) != 1 || countPinnedKey(after, grammarNeighbourKey) != 1 {
			t.Fatalf("saved effective membership wrong: %q", after)
		}
		if !host.tableEnabled(t) {
			t.Fatal("retry did not commit enabled=true for an enable")
		}
	})
}

// F1045-S1-01R, edit arm: an explicit enabled value is a membership request and
// must converge even when the stored flag already agrees, while an omitted
// enabled must leave membership alone.
func TestEditClientExplicitEnabledOutranksMatchingStoredFlag(t *testing.T) {
	ctx := context.Background()
	host, mgr, server := newApplyFailHost(t, "", false, false)
	neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
	raw := grammarInterfaceConfig() + testLegacyPeerSec + neighbour
	if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
		t.Fatalf("raw configuration save: %v", err)
	}
	if !host.savedPeer() || !host.peerActive || host.tableEnabled(t) {
		t.Fatalf("precondition: saved=%t runtime=%t flag=%t", host.savedPeer(), host.peerActive, host.tableEnabled(t))
	}

	// Omitted enabled: metadata only, membership untouched.
	copies, syncs := host.copies, host.syncAttempts
	if err := mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"name": "metadata only"}); err != nil {
		t.Fatalf("metadata edit: %v", err)
	}
	if !host.peerActive || !host.savedPeer() {
		t.Fatal("an omitted enabled value changed membership")
	}
	if host.copies != copies || host.syncAttempts != syncs {
		t.Fatalf("a metadata-only edit wrote the configuration (copies %d, syncs %d)", host.copies-copies, host.syncAttempts-syncs)
	}

	// Explicit disable: the stored flag already says disabled, but the running
	// interface does not, so the request must still converge.
	if err := mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"enabled": false}); err != nil {
		t.Fatalf("explicit disable: %v", err)
	}
	after := string(host.client.files[legacyConfigPath])
	if host.peerActive || host.savedPeer() {
		t.Fatalf("explicit disable reported success with membership still present (runtime=%t saved=%t)", host.peerActive, host.savedPeer())
	}
	if countPinnedKey(after, testLegacyPeerPubKey) != 0 || countPinnedKey(after, grammarNeighbourKey) != 1 {
		t.Fatalf("explicit disable did not converge effective membership and keep the neighbour: %q", after)
	}
	table, err := ParseClientsTable(string(host.client.files[clientsTablePath]))
	if err != nil || len(table) != 1 || table[0].UserData.Enabled || table[0].UserData.ClientName != "metadata only" {
		t.Fatalf("clients table wrong after explicit disable: %+v (err %v)", table, err)
	}

	// Settled explicit request: saved state, flag and running membership all
	// already agree, so nothing may be written at all.
	tableBefore := string(host.client.files[clientsTablePath])
	copies, syncs = host.copies, host.syncAttempts
	if err := mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"enabled": false}); err != nil {
		t.Fatalf("settled explicit disable: %v", err)
	}
	if host.copies != copies || host.syncAttempts != syncs {
		t.Fatalf("settled explicit disable wrote state (copies %d, syncs %d)", host.copies-copies, host.syncAttempts-syncs)
	}
	if got := string(host.client.files[clientsTablePath]); got != tableBefore {
		t.Fatalf("settled explicit disable rewrote the clients table:\n%s", got)
	}
}

// F1045-S1-02R: the pinned tool reads the LAST PublicKey assignment of a
// section, so removal must use that effective key. Both orderings must leave
// the intended effective membership and keep the neighbouring block.
func TestPeerSetterRemovesByEffectiveLastKey(t *testing.T) {
	ctx := context.Background()
	interfaceText := grammarInterfaceConfig()
	targetBlock := "\n[Peer] # target\nPublicKey = " + testLegacyPeerPubKey + " # canonical\nAllowedIPs = " + testLegacyPeerIP + "/32\n"
	neighbourBlock := "\n[Peer] # neighbour\nPublicKey = " + grammarNeighbourKey + "\nAllowedIPs = 10.100.0.3/32\n"

	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "effective-key-is-last",
			raw: interfaceText +
				strings.Replace(targetBlock, "PublicKey = "+testLegacyPeerPubKey, "PublicKey = "+grammarNeighbourKey+"\nPublicKey = "+testLegacyPeerPubKey, 1) +
				neighbourBlock,
		},
		{
			name: "neighbour-effective-key-is-last",
			raw: interfaceText + targetBlock +
				strings.Replace(neighbourBlock, "PublicKey = "+grammarNeighbourKey, "PublicKey = "+testLegacyPeerPubKey+"\nPublicKey = "+grammarNeighbourKey, 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clients := defaultLegacyClients()
			client, mgr, server := newLegacyServerMock("", clients)
			if err := mgr.WriteConfiguration(ctx, server, tc.raw); err != nil {
				t.Fatalf("raw configuration save: %v", err)
			}
			copies := countConfigCopies(client)
			if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
				t.Fatalf("disable by the effective key failed: %v", err)
			}
			after := string(client.files[legacyConfigPath])
			if *copies == 0 {
				t.Fatal("disable of a present effective peer wrote no configuration")
			}
			if got := countPinnedKey(after, testLegacyPeerPubKey); got != 0 {
				t.Fatalf("expected 0 effective target peers, got %d:\n%s", got, after)
			}
			if got := countPinnedKey(after, grammarNeighbourKey); got != 1 {
				t.Fatalf("expected the neighbouring block to survive with 1 effective peer, got %d:\n%s", got, after)
			}
			if got := strings.Count(after, "[Peer]"); got != 1 {
				t.Fatalf("expected exactly one peer block to remain, got %d:\n%s", got, after)
			}
			table, err := ParseClientsTable(string(client.files[clientsTablePath]))
			if err != nil || len(table) != 1 || table[0].UserData.Enabled {
				t.Fatalf("expected one disabled client, got %+v (err %v)", table, err)
			}
		})
	}
}

// F1045-S1-02R: the pinned command drops whitespace inside a directive, so a
// key pasted with padding is the same peer. A repeat enable must therefore stay
// a settled no-op instead of appending a duplicate declaration.
func TestPeerSetterPaddedKeyIsSettledNoOp(t *testing.T) {
	ctx := context.Background()
	padded := testLegacyPeerPubKey[:22] + " " + testLegacyPeerPubKey[22:]
	raw := grammarInterfaceConfig() +
		"\n[Peer]\nPublicKey = " + padded + "\nPresharedKey = " + testLegacyPeerPSK + "\nAllowedIPs = " + testLegacyPeerIP + "/32\n" +
		peerSection(grammarNeighbourKey, "10.100.0.3")
	if countPinnedKey(raw, testLegacyPeerPubKey) != 1 {
		t.Fatalf("fixture must declare the target exactly once under the pinned rule: %q", raw)
	}

	client, mgr, server := newLegacyServerMock("", defaultLegacyClients())
	if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
		t.Fatalf("raw configuration save: %v", err)
	}
	if got := string(client.files[legacyConfigPath]); got != raw {
		t.Fatalf("raw writer did not retain the submitted bytes:\n%s", got)
	}
	copies := countConfigCopies(client)
	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("repeat enable of a padded key failed: %v", err)
	}
	after := string(client.files[legacyConfigPath])
	if *copies != 0 {
		t.Fatalf("repeat enable of a padded key issued %d configuration copies, want 0", *copies)
	}
	if after != raw {
		t.Fatalf("repeat enable rewrote the settled configuration:\nbefore:\n%s\nafter:\n%s", raw, after)
	}
	if countPinnedKey(after, testLegacyPeerPubKey) != 1 || countPinnedKey(after, grammarNeighbourKey) != 1 {
		t.Fatalf("repeat enable changed effective membership:\n%s", after)
	}
}

// F1045-S1-02R, byte preservation: a settled disable (target genuinely absent)
// must not rewrite anything, including trailing blank lines, and must not report
// a write it did not need.
func TestPeerSetterSettledDisableLeavesBytesUntouched(t *testing.T) {
	ctx := context.Background()
	clients := defaultLegacyClients()
	clients[0].UserData.Enabled = false
	client, mgr, server := newLegacyServerMock("", clients)
	raw := grammarInterfaceConfig() + peerSection(grammarNeighbourKey, "10.100.0.3") + "\n\n"
	if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
		t.Fatalf("raw configuration save: %v", err)
	}
	copies := countConfigCopies(client)
	if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
		t.Fatalf("settled disable failed: %v", err)
	}
	if *copies != 0 {
		t.Fatalf("settled disable issued %d configuration copies, want 0", *copies)
	}
	if got := string(client.files[legacyConfigPath]); got != raw {
		t.Fatalf("settled disable rewrote the configuration:\nbefore:\n%q\nafter:\n%q", raw, got)
	}
}

// The convergence decision cannot be made without an observation. When the
// running interface cannot be read, the request must fail instead of reporting
// success from saved state and the flag.
func TestPeerSetterRefusesSuccessWhenRuntimeCannotBeObserved(t *testing.T) {
	ctx := context.Background()
	host, mgr, server := newApplyFailHost(t, testLegacyPeerSec, true, false)
	host.failObserve = true
	before := string(host.client.files[legacyConfigPath])
	tableBefore := string(host.client.files[clientsTablePath])

	err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true)
	if err == nil || !strings.Contains(err.Error(), "observe the running AmneziaWG interface") {
		t.Fatalf("expected an observation error, got %v", err)
	}
	if host.copies != 0 {
		t.Fatalf("a settled request that cannot be observed issued %d configuration copies, want 0", host.copies)
	}
	if got := string(host.client.files[legacyConfigPath]); got != before {
		t.Fatalf("configuration was rewritten despite the failed observation:\n%s", got)
	}
	if got := string(host.client.files[clientsTablePath]); got != tableBefore {
		t.Fatalf("clients table was rewritten despite the failed observation:\n%s", got)
	}
}

// A managed key the pinned grammar cannot carry under the same identity (it
// would drop the padding and store a different peer) is refused before any
// success is reported or anything is written.
func TestPeerSetterRefusesUnrepresentableManagedKey(t *testing.T) {
	ctx := context.Background()
	clients := defaultLegacyClients()
	clients[0].ClientID = "pub key123456789012345678901234567890="
	client, mgr, server := newLegacyServerMock("", clients)
	copies := countConfigCopies(client)

	err := mgr.ToggleClient(ctx, server, clients[0].ClientID, true)
	if err == nil || !strings.Contains(err.Error(), "not representable in the configuration grammar") {
		t.Fatalf("expected an unrepresentable-key refusal, got %v", err)
	}
	if *copies != 0 {
		t.Fatalf("unrepresentable key issued %d configuration copies, want 0", *copies)
	}
	if got := string(client.files[legacyConfigPath]); got != legacyInterfaceConfig {
		t.Fatalf("unrepresentable key changed the configuration:\n%s", got)
	}
}
