package ingress

import (
	"net/netip"
	"testing"
)

// owner builds one ownership record for the address under test.
func owner(peerKey, connID, userID, ip string) PeerOwnership {
	return PeerOwnership{
		PeerPublicKey: peerKey,
		ConnectionID:  connID,
		UserID:        userID,
		IP:            netip.MustParseAddr(ip),
	}
}

// A3/A5: the authorization incarnation is minted once per address and never
// reissued, so an A -> B -> A sequence (the same key, connection, user and
// address published again after a removal) can never make a retired stamp
// valid again.
func TestResolverAuthorizeTokensAreNeverReused(t *testing.T) {
	const ip = "10.40.0.2"
	r := NewResolver()

	if err := r.Update(owner("peer-a", "conn-a", "user-a", ip)); err != nil {
		t.Fatalf("first install: %v", err)
	}
	_, first, ok := r.Authorize(netip.MustParseAddr(ip))
	if !ok || first == 0 {
		t.Fatalf("first authorization = (%d, %v), want a real token", first, ok)
	}

	// Same key, same address, different user: a different principal.
	if err := r.Update(owner("peer-a", "conn-a", "user-b", ip)); err != nil {
		t.Fatalf("second install: %v", err)
	}
	_, second, ok := r.Authorize(netip.MustParseAddr(ip))
	if !ok || second == first {
		t.Fatalf("a changed owner kept the previous incarnation: first=%d second=%d", first, second)
	}

	// Withdraw, then publish the ORIGINAL ownership again.
	if _, removed := r.Remove("peer-a"); !removed {
		t.Fatal("remove did not report the tracked peer")
	}
	if _, _, ok := r.Authorize(netip.MustParseAddr(ip)); ok {
		t.Fatal("a withdrawn address still authorizes")
	}
	if err := r.Update(owner("peer-a", "conn-a", "user-a", ip)); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	_, third, ok := r.Authorize(netip.MustParseAddr(ip))
	if !ok || third == first || third == second {
		t.Fatalf("re-created address reused a retired incarnation: first=%d second=%d third=%d", first, second, third)
	}
}

// A6: publishing the SAME authorization again is not a transition. Routine
// rekey, roaming and backend migration re-publish ownership, and an unchanged
// address must keep its incarnation so queued packets are not invalidated.
// A change to ANY identity field of one peer's record must not touch another
// peer's incarnation.
func TestReplacePreservesIncarnationsForUnchangedOwnershipOnly(t *testing.T) {
	const (
		ipA = "10.40.0.2"
		ipB = "10.40.0.3"
	)
	r := NewResolver()
	base := []PeerOwnership{
		owner("peer-a", "conn-a", "user-a", ipA),
		owner("peer-b", "conn-b", "user-b", ipB),
	}
	if err := r.Replace(base); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	_, tokenA, _ := r.Authorize(netip.MustParseAddr(ipA))
	_, tokenB, _ := r.Authorize(netip.MustParseAddr(ipB))

	// Unchanged republication (rekey / re-sync / re-admission).
	if err := r.Replace(base); err != nil {
		t.Fatalf("republish: %v", err)
	}
	if _, got, _ := r.Authorize(netip.MustParseAddr(ipA)); got != tokenA {
		t.Fatalf("unchanged republication bumped A's incarnation: %d -> %d", tokenA, got)
	}

	// B's connection is recreated: B is a new incarnation, A is untouched.
	changed := []PeerOwnership{
		owner("peer-a", "conn-a", "user-a", ipA),
		owner("peer-b", "conn-b2", "user-b", ipB),
	}
	if err := r.Replace(changed); err != nil {
		t.Fatalf("moved publish: %v", err)
	}
	_, gotA, _ := r.Authorize(netip.MustParseAddr(ipA))
	_, gotB, _ := r.Authorize(netip.MustParseAddr(ipB))
	if gotA != tokenA {
		t.Fatalf("an unrelated peer's transition bumped A's incarnation: %d -> %d", tokenA, gotA)
	}
	if gotB == tokenB {
		t.Fatalf("a recreated connection kept B's previous incarnation: %d", gotB)
	}
}

// A2 at the resolver level: the stamper parses the source out of the packet it
// is handed and returns THAT address's incarnation, so two packets of one
// write batch are stamped independently.
func TestPacketStamperStampsPerPacketSource(t *testing.T) {
	const (
		ipA = "10.40.0.2"
		ipB = "10.40.0.3"
	)
	r := NewResolver()
	if err := r.Replace([]PeerOwnership{
		owner("peer-a", "conn-a", "user-a", ipA),
		owner("peer-b", "conn-b", "user-b", ipB),
	}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	stamp := r.NewPacketStamper()

	pktA := buildPacket(t, netip.MustParseAddr(ipA), 40)
	pktB := buildPacket(t, netip.MustParseAddr(ipB), 40)
	tokenA, okA := stamp(pktA)
	tokenB, okB := stamp(pktB)
	_, wantA, _ := r.Authorize(netip.MustParseAddr(ipA))
	_, wantB, _ := r.Authorize(netip.MustParseAddr(ipB))

	if !okA || !okB || tokenA != wantA || tokenB != wantB || tokenA == tokenB {
		t.Fatalf("stamper tokens = (%d, %d) ok=(%v, %v), want (%d, %d) distinct", tokenA, tokenB, okA, okB, wantA, wantB)
	}

	// An unowned address and a malformed packet are not stamped at all.
	if _, ok := stamp(buildPacket(t, netip.MustParseAddr("10.40.9.9"), 40)); ok {
		t.Fatal("stamper authorized an unowned source address")
	}
	if _, ok := stamp([]byte{0x00, 0x01}); ok {
		t.Fatal("stamper authorized a malformed packet")
	}
}
