package awg

import (
	"context"
	"strings"
	"testing"
)

// grammarNeighbourKey is an unrelated peer that must survive every mutation of
// the target peer's section.
const grammarNeighbourKey = "neighbour-peer-1234567890123456789012="

// grammarInterfaceConfig is an [Interface] block that already carries the
// managed 'Table = off' directive and AWG parameters the raw writer validates,
// so a peer-only edit neither gains nor loses interface lines and any byte
// difference is the peer mutation itself.
func grammarInterfaceConfig() string {
	return `[Interface]
PrivateKey = serverPrivKey1234567890123456789012345=
Address = 10.100.0.1/16
ListenPort = 55424
MTU = 1280
S1 = 12
S2 = 24
H1 = 100
H2 = 200
H3 = 300
H4 = 400
Table = off
`
}

// countConfigCopies counts configuration copies while the fake keeps behaving
// normally, so "no write" is measured rather than inferred from equal bytes.
func countConfigCopies(client *mockAWGSSHClient) *int {
	copies := 0
	client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_edit_config") {
			copies++
		}
		return client.defaultRunSudo(cmd)
	}
	return &copies
}

func peerKeysIn(conf string) []string {
	_, peers, _ := ParseServerConfig(conf)
	keys := make([]string, 0, len(peers))
	for _, peer := range peers {
		keys = append(keys, peer.PublicKey)
	}
	return keys
}

func containsKey(keys []string, want string) bool {
	for _, key := range keys {
		if key == want {
			return true
		}
	}
	return false
}

// The setter must read the supported configuration grammar the way the raw
// writer preserves it and the pinned tools accept it: an inline comment on a
// [Peer] header or on a PublicKey directive does not change which peer the text
// declares. Presence, insertion and removal therefore have to agree, or a
// repeat enable appends a duplicate section and a disable reports success while
// leaving the peer in place.
func TestPeerSetterMatchesSupportedConfigurationGrammar(t *testing.T) {
	ctx := context.Background()

	t.Run("enable-preserves-annotated-peer", func(t *testing.T) {
		peer := "\n[Peer] # office link\nAllowedIPs = " + testLegacyPeerIP + "/32\n" +
			"# hand-written note kept by the raw writer\nPresharedKey = " + testLegacyPeerPSK + "\n" +
			"Endpoint = 198.51.100.12:55424\nPersistentKeepalive = 25\nPublicKey = " + testLegacyPeerPubKey + "\n"
		neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
		client, mgr, server := newLegacyServerMock("", defaultLegacyClients())
		raw := grammarInterfaceConfig() + peer + neighbour

		if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
			t.Fatalf("raw configuration writer rejected the fixture: %v", err)
		}
		if got := string(client.files[legacyConfigPath]); got != raw {
			t.Fatalf("raw writer did not retain the submitted bytes\nwant:\n%s\ngot:\n%s", raw, got)
		}

		copies := countConfigCopies(client)
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
			t.Fatalf("ToggleClient(enable) on an annotated peer failed: %v", err)
		}

		after := string(client.files[legacyConfigPath])
		if *copies != 0 {
			t.Fatalf("repeat enable of an annotated peer issued %d configuration copies, want 0", *copies)
		}
		if after != raw {
			t.Fatalf("repeat enable rewrote an annotated configuration\nbefore:\n%s\nafter:\n%s", raw, after)
		}
		if got := strings.Count(after, testLegacyPeerPubKey); got != 1 {
			t.Fatalf("expected the peer public key exactly once, got %d:\n%s", got, after)
		}
		if !strings.Contains(after, grammarNeighbourKey) {
			t.Fatalf("disable/enable touched the neighbouring peer:\n%s", after)
		}
	})

	for _, operation := range []string{"toggle", "edit"} {
		t.Run("disable-removes-annotated-key/"+operation, func(t *testing.T) {
			peer := strings.Replace(testLegacyPeerSec, testLegacyPeerPubKey+"\n", testLegacyPeerPubKey+" # office link\n", 1)
			neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
			client, mgr, server := newLegacyServerMock("", defaultLegacyClients())
			raw := grammarInterfaceConfig() + peer + neighbour

			if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
				t.Fatalf("raw configuration writer rejected the fixture: %v", err)
			}
			if got := string(client.files[legacyConfigPath]); got != raw {
				t.Fatalf("raw writer did not retain the submitted bytes\nwant:\n%s\ngot:\n%s", raw, got)
			}
			// The panel's own parser resolves the annotated key, so the fixture
			// models a peer the configured tools really honour.
			if keys := peerKeysIn(raw); !containsKey(keys, testLegacyPeerPubKey) {
				t.Fatalf("fixture must start with a parseable matching peer, got keys %v", keys)
			}

			var err error
			if operation == "edit" {
				err = mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"enabled": false})
			} else {
				err = mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false)
			}
			if err != nil {
				t.Fatalf("%s disable failed: %v", operation, err)
			}

			after := string(client.files[legacyConfigPath])
			if strings.Contains(after, testLegacyPeerPubKey) {
				t.Fatalf("disable recorded success but left the peer in the saved configuration:\n%s", after)
			}
			if !strings.Contains(after, grammarNeighbourKey) {
				t.Fatalf("disable removed or damaged the neighbouring peer:\n%s", after)
			}
			if got := strings.Count(after, "[Peer]"); got != 1 {
				t.Fatalf("expected exactly the neighbouring peer to remain, got %d peer sections:\n%s", got, after)
			}
			table, err := ParseClientsTable(string(client.files[clientsTablePath]))
			if err != nil || len(table) != 1 || table[0].UserData.Enabled {
				t.Fatalf("expected one disabled client, got %+v (err %v)", table, err)
			}
		})
	}

	// Control: the plain canonical case keeps behaving exactly as before, so the
	// annotated variants above are a grammar fix and not a behaviour change.
	t.Run("canonical-control", func(t *testing.T) {
		neighbour := peerSection(grammarNeighbourKey, "10.100.0.3")
		client, mgr, server := newLegacyServerMock("", defaultLegacyClients())
		raw := grammarInterfaceConfig() + testLegacyPeerSec + neighbour

		if err := mgr.WriteConfiguration(ctx, server, raw); err != nil {
			t.Fatalf("raw configuration writer rejected the canonical fixture: %v", err)
		}

		copies := countConfigCopies(client)
		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, true); err != nil {
			t.Fatalf("repeat enable of a canonical peer failed: %v", err)
		}
		if after := string(client.files[legacyConfigPath]); after != raw || *copies != 0 {
			t.Fatalf("repeat enable of a canonical peer changed state: copies=%d\n%s", *copies, after)
		}

		if err := mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, false); err != nil {
			t.Fatalf("disable of a canonical peer failed: %v", err)
		}
		after := string(client.files[legacyConfigPath])
		if strings.Contains(after, testLegacyPeerPubKey) {
			t.Fatalf("disable left the canonical peer in the saved configuration:\n%s", after)
		}
		if !strings.Contains(after, grammarNeighbourKey) {
			t.Fatalf("disable removed the neighbouring peer:\n%s", after)
		}
	})
}
