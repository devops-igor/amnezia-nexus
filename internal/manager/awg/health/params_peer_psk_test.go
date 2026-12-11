package health

import "testing"

// The peer preshared key is one credential with several stored spellings, and
// the device renderer and the metadata normalizer must resolve exactly the same
// set: a spelling the renderer picks up is a spelling the normalizer has to keep
// out of the effective parameter map, or the managed peer is configured with a
// key its registration does not have.
func TestIsAWGPeerPresharedKeyResolvesEveryStoredSpelling(t *testing.T) {
	cases := []struct {
		key  string
		want bool
	}{
		{"preshared_key", true},
		{"psk", true},
		{"presharedkey", true},
		{"PresharedKey", true},
		{"Preshared-Key", true},
		{" PRESHARED_KEY ", false}, // readers trim before lookup; the key itself is not padded
		{"PSK", true},
		{"psk_key", false},
		{"peer_psk", false},
		{"header_protection_key", false},
		{"public_key", false},
		{"i1", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsAWGPeerPresharedKey(tc.key); got != tc.want {
			t.Errorf("IsAWGPeerPresharedKey(%q) = %t, want %t", tc.key, got, tc.want)
		}
	}
}

// Every spelling the definition publishes must be recognized by the predicate,
// and the canonical spelling must be the first one so a producer that writes the
// first entry writes the spelling readers prefer.
func TestAWGPeerPresharedKeySpellingsAreSelfConsistent(t *testing.T) {
	spellings := AWGPeerPresharedKeySpellings()
	if len(spellings) == 0 {
		t.Fatal("the peer preshared key definition is empty")
	}
	if spellings[0] != AWGParamPeerPresharedKey {
		t.Errorf("first spelling = %q, want the canonical %q", spellings[0], AWGParamPeerPresharedKey)
	}
	for _, spelling := range spellings {
		if !IsAWGPeerPresharedKey(spelling) {
			t.Errorf("published spelling %q is not recognized by IsAWGPeerPresharedKey", spelling)
		}
	}
	// The published slice is a copy: a caller cannot rewrite the shared table.
	spellings[0] = "rewritten"
	if got := AWGPeerPresharedKeySpellings()[0]; got != AWGParamPeerPresharedKey {
		t.Errorf("a caller mutated the shared definition: first spelling is now %q", got)
	}
}
