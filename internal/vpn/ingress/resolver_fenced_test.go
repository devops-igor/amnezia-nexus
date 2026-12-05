package ingress

// Issue #408 F408-02A: the fenced publication contract. The decision runs with
// every affected address's exclusive admission fence held (proven by the vpn
// reconciler oracles); here the contract itself is pinned: only the selected
// candidates are installed, an aborted or malformed decision changes nothing,
// and an unchanged address keeps its incarnation.

import (
	"errors"
	"net/netip"
	"testing"
)

func TestReplaceFencedInstallsOnlyTheDecidedSubset(t *testing.T) {
	ipA := netip.MustParseAddr("10.40.0.2")
	ipB := netip.MustParseAddr("10.40.0.3")
	ownerA := PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-a", UserID: "user-a", IP: ipA}
	ownerB := PeerOwnership{PeerPublicKey: testPeer2, ConnectionID: "conn-b", UserID: "user-b", IP: ipB}

	r := NewResolver()
	for _, owner := range []PeerOwnership{ownerA, ownerB} {
		if err := r.Update(owner); err != nil {
			t.Fatalf("seed resolver: %v", err)
		}
	}
	_, tokenA, ok := r.Authorize(ipA)
	if !ok {
		t.Fatal("fixture did not publish the first address")
	}

	// Publish only the first candidate: it is unchanged, so its incarnation
	// must survive, and the second address is withdrawn.
	if err := r.ReplaceFenced([]PeerOwnership{ownerA, ownerB}, func() ([]int, error) {
		return []int{0}, nil
	}); err != nil {
		t.Fatalf("fenced publication: %v", err)
	}
	if owner, got, tracked := r.Authorize(ipA); !tracked || owner != ownerA || got != tokenA {
		t.Fatalf("the selected candidate was not preserved: tracked=%v owner=%+v token=%d want %d", tracked, owner, got, tokenA)
	}
	if _, _, tracked := r.Authorize(ipB); tracked {
		t.Fatal("a candidate the decision withheld was published")
	}
}

func TestReplaceFencedRefusesAnUnusableDecisionWithoutChangingTheMap(t *testing.T) {
	ipA := netip.MustParseAddr("10.40.0.2")
	ipB := netip.MustParseAddr("10.40.0.3")
	ownerA := PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-a", UserID: "user-a", IP: ipA}
	ownerB := PeerOwnership{PeerPublicKey: testPeer2, ConnectionID: "conn-b", UserID: "user-b", IP: ipB}

	r := NewResolver()
	if err := r.Update(ownerA); err != nil {
		t.Fatalf("seed resolver: %v", err)
	}
	_, tokenA, ok := r.Authorize(ipA)
	if !ok {
		t.Fatal("fixture did not publish the address")
	}
	candidates := []PeerOwnership{ownerA, ownerB}

	cases := []struct {
		name   string
		decide func() ([]int, error)
	}{
		{name: "nil decision", decide: nil},
		{name: "decision error", decide: func() ([]int, error) { return nil, errors.New("authority re-read failed") }},
		{name: "index out of range", decide: func() ([]int, error) { return []int{2}, nil }},
		{name: "not increasing", decide: func() ([]int, error) { return []int{1, 0}, nil }},
		{name: "duplicate index", decide: func() ([]int, error) { return []int{0, 0}, nil }},
	}
	for _, tc := range cases {
		if err := r.ReplaceFenced(candidates, tc.decide); err == nil {
			t.Fatalf("%s: publication accepted an unusable decision", tc.name)
		}
		owner, got, tracked := r.Authorize(ipA)
		if !tracked || owner != ownerA || got != tokenA {
			t.Fatalf("%s: the published map changed: tracked=%v owner=%+v token=%d", tc.name, tracked, owner, got)
		}
		if _, _, tracked := r.Authorize(ipB); tracked {
			t.Fatalf("%s: an unselected candidate was published", tc.name)
		}
	}
}
