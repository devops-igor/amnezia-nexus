package ingress

// Issue #408 F408-02A/F408-04: the fenced publication contract.
//
// The decision runs with every affected address's exclusive admission fence
// held AND holds its own exclusion across the map swap, because the swap is a
// continuation of the decision (commit) rather than a later step. These tests
// pin the contract itself: only the committed candidates are installed, a plan
// that errors or never commits changes nothing, a malformed decision is
// refused, an unchanged address keeps its incarnation, and a candidate whose
// authorization was invalidated since it was published gets a FRESH one.

import (
	"errors"
	"net/netip"
	"testing"
)

func TestReplaceFencedInstallsOnlyTheCommittedSubset(t *testing.T) {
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

	// Publish only the first candidate: it is unchanged and nothing
	// invalidated it, so its incarnation must survive, and the second
	// address is withdrawn.
	if err := r.ReplaceFenced([]PeerOwnership{ownerA, ownerB}, func(commit func(Publication) error) error {
		return commit(Publication{Selected: []int{0}})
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

func TestReplaceFencedRefreshesTheIncarnationOfAnInvalidatedAuthorization(t *testing.T) {
	ip := netip.MustParseAddr("10.40.0.2")
	owner := PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-a", UserID: "user-a", IP: ip}

	r := NewResolver()
	if err := r.Update(owner); err != nil {
		t.Fatalf("seed resolver: %v", err)
	}
	_, token0, ok := r.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not publish the address")
	}

	// The ownership is unchanged, but the authorization that was serving it
	// has been invalidated: the incarnation must not be preserved.
	if err := r.ReplaceFenced([]PeerOwnership{owner}, func(commit func(Publication) error) error {
		return commit(Publication{Selected: []int{0}, Refresh: []int{0}})
	}); err != nil {
		t.Fatalf("refreshing publication: %v", err)
	}
	got, token1, tracked := r.Authorize(ip)
	if !tracked || got != owner {
		t.Fatalf("the refreshed publication changed the owner: tracked=%v owner=%+v", tracked, got)
	}
	if token1 == token0 {
		t.Fatalf("an invalidated authorization kept its incarnation (%d)", token1)
	}

	// The NEXT publication of the same authorization, with nothing
	// invalidated in between, must keep the refreshed incarnation: the
	// refresh is the invalidation, not churn on every pass.
	if err := r.ReplaceFenced([]PeerOwnership{owner}, func(commit func(Publication) error) error {
		return commit(Publication{Selected: []int{0}})
	}); err != nil {
		t.Fatalf("preserving publication: %v", err)
	}
	if _, token2, tracked := r.Authorize(ip); !tracked || token2 != token1 {
		t.Fatalf("the refreshed incarnation was churned by an unchanged pass: tracked=%v token=%d want %d", tracked, token2, token1)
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
		name string
		plan func(commit func(Publication) error) error
	}{
		{name: "nil plan", plan: nil},
		{name: "plan error", plan: func(func(Publication) error) error {
			return errors.New("authority re-read failed")
		}},
		{name: "plan never commits", plan: func(func(Publication) error) error { return nil }},
		{name: "index out of range", plan: func(commit func(Publication) error) error {
			return commit(Publication{Selected: []int{2}})
		}},
		{name: "not increasing", plan: func(commit func(Publication) error) error {
			return commit(Publication{Selected: []int{1, 0}})
		}},
		{name: "duplicate index", plan: func(commit func(Publication) error) error {
			return commit(Publication{Selected: []int{0, 0}})
		}},
		{name: "refresh of an unselected candidate", plan: func(commit func(Publication) error) error {
			return commit(Publication{Selected: []int{0}, Refresh: []int{1}})
		}},
	}
	for _, tc := range cases {
		if err := r.ReplaceFenced(candidates, tc.plan); err == nil {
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

// TestReplaceFencedRefusesASecondCommit pins the single-commit contract: the
// swap is the end of the decision, not something a plan may do twice. The first
// commit has already installed (the map cannot be un-swapped), so the value of
// this check is that the caller sees a failure and fails closed.
func TestReplaceFencedRefusesASecondCommit(t *testing.T) {
	ipA := netip.MustParseAddr("10.40.0.2")
	ownerA := PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-a", UserID: "user-a", IP: ipA}

	r := NewResolver()
	if err := r.Update(ownerA); err != nil {
		t.Fatalf("seed resolver: %v", err)
	}
	err := r.ReplaceFenced([]PeerOwnership{ownerA}, func(commit func(Publication) error) error {
		if err := commit(Publication{Selected: []int{0}}); err != nil {
			return err
		}
		return commit(Publication{Selected: []int{0}})
	})
	if err == nil {
		t.Fatal("publication accepted a plan that committed twice")
	}
}
