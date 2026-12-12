package ingress

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// A4: a packet admitted under an ownership incarnation that is no longer
// current is dropped as stale BEFORE any effect — no admission, no session, no
// route, no backend submission — and a valid packet for the NEW incarnation
// still reaches the backend, so the drop is discriminating rather than a
// blanket refusal.
func TestHandlePacketDropsStaleOwnershipBeforeAnyEffect(t *testing.T) {
	const assignedIP = "10.40.0.2"
	router, resolver, admission, fwd := fixture(t, testPeer1, assignedIP)
	ip := netip.MustParseAddr(assignedIP)
	queued := buildPacket(t, ip, 40)

	// The packet is accepted while the original owner holds the address.
	_, tokenA, ok := resolver.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	envelope := virtualtun.OutboundPacket{Payload: queued, Token: tokenA, Stamped: true}

	// The durable owner moves: same peer key, same address, different user.
	if err := resolver.Update(PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-1", UserID: "user-2", IP: ip}); err != nil {
		t.Fatalf("reassign: %v", err)
	}

	err := router.HandlePacket(envelope)
	if !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("stale packet = %v, want ErrDropStaleOwnership", err)
	}
	stats := router.StatsSnapshot()
	if stats.StaleOwnershipDrops != 1 {
		t.Fatalf("StaleOwnershipDrops = %d, want exactly 1", stats.StaleOwnershipDrops)
	}
	if stats.UnmappedSourceIPDrops != 0 || stats.OwnershipMismatchDrops != 0 || stats.MalformedPacketDrops != 0 || stats.AdmissionRejectedDrops != 0 {
		t.Fatalf("a stale packet was also counted as another reason: %+v", stats)
	}
	if stats.AdmittedSessions != 0 {
		t.Fatalf("the stale packet ran admission (%d)", stats.AdmittedSessions)
	}
	if got := admission.calls(testPeer1); got != 0 {
		t.Fatalf("admission ran %d times for a stale packet, want 0", got)
	}
	queue, ok := fwd.GetBackendPacketChannel(42)
	if !ok {
		t.Fatal("backend queue missing")
	}
	select {
	case work := <-queue:
		t.Fatalf("the stale packet reached the backend: %x", work.Bytes())
	case <-time.After(100 * time.Millisecond):
	}

	// Positive control: the SAME payload stamped with the current incarnation
	// is admitted and delivered, so the drop above is about provenance.
	if err := router.HandlePacket(outbound(router, queued)); err != nil {
		t.Fatalf("current-incarnation packet: %v", err)
	}
	if got := router.StatsSnapshot().StaleOwnershipDrops; got != 1 {
		t.Fatalf("a valid packet changed the stale counter to %d", got)
	}
	select {
	case work := <-queue:
		if !bytes.Equal(work.Bytes(), queued) {
			t.Fatalf("backend got %x, want %x", work.Bytes(), queued)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the valid packet never reached the backend")
	}
}

// A2/A4: a fully withdrawn address distinguishes a RETIRED stamp from a
// packet that never carried one. The retired stamp is the stale-ownership
// loss; a packet the write boundary could not stamp at all is unmapped, which
// is the population it always belonged to.
func TestHandlePacketClassifiesRetiredStampAndAbsentStampSeparately(t *testing.T) {
	const assignedIP = "10.40.0.2"
	router, resolver, admission, _ := fixture(t, testPeer1, assignedIP)
	ip := netip.MustParseAddr(assignedIP)

	_, token, ok := resolver.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	if _, removed := resolver.Remove(testPeer1); !removed {
		t.Fatal("remove did not report the tracked peer")
	}

	stamped := buildPacket(t, ip, 41)
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: stamped, Token: token, Stamped: true}); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("retired-stamp packet = %v, want ErrDropStaleOwnership", err)
	}
	unstamped := buildPacket(t, ip, 42)
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: unstamped}); !errors.Is(err, ErrDropUnmapped) {
		t.Fatalf("stamp-less packet for an unknown address = %v, want ErrDropUnmapped", err)
	}
	stats := router.StatsSnapshot()
	if stats.StaleOwnershipDrops != 1 || stats.UnmappedSourceIPDrops != 1 {
		t.Fatalf("classification = %+v, want 1 stale and 1 unmapped", stats)
	}
	if got := admission.calls(testPeer1); got != 0 {
		t.Fatalf("admission ran %d times for dropped packets", got)
	}
}

// A8: the loss is exported under one dedicated low-cardinality key — no peer
// key, address or payload label — alongside the counters that already exist.
func TestRouterStaleOwnershipReasonIsExportedUnderItsOwnKey(t *testing.T) {
	router, resolver, _, _ := fixture(t, testPeer1, "10.40.0.2")
	ip := netip.MustParseAddr("10.40.0.2")
	_, token, ok := resolver.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	if err := resolver.Update(PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-1", UserID: "user-2", IP: ip}); err != nil {
		t.Fatalf("reassign: %v", err)
	}
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: buildPacket(t, ip, 44), Token: token, Stamped: true}); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("stale packet = %v", err)
	}

	encoded, err := json.Marshal(router.StatsSnapshot())
	if err != nil {
		t.Fatalf("marshal stats: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if got, ok := fields["stale_ownership_drops"]; !ok || got != float64(1) {
		t.Fatalf("stale_ownership_drops = %v (present=%v), want 1", got, ok)
	}
	// Cardinality: the published value is a scalar counter, not a labelled
	// breakdown — there is no peer key, address or payload dimension to grow
	// with traffic.
	if _, scalar := fields["stale_ownership_drops"].(float64); !scalar {
		t.Fatalf("stale_ownership_drops is not a scalar counter: %T", fields["stale_ownership_drops"])
	}
}

// A2: an AUTHORIZED address whose packet carries no stamp cannot be admitted.
// A device without a stamper therefore fails closed instead of falling back to
// "whoever owns the address now".
func TestHandlePacketRefusesUnstampedPacketForAuthorizedAddress(t *testing.T) {
	const assignedIP = "10.40.0.2"
	router, _, admission, _ := fixture(t, testPeer1, assignedIP)

	pkt := buildPacket(t, netip.MustParseAddr(assignedIP), 43)
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: pkt}); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("unstamped packet for an authorized address = %v, want ErrDropStaleOwnership", err)
	}
	if got := admission.calls(testPeer1); got != 0 {
		t.Fatalf("admission ran %d times for an unattributable packet, want 0", got)
	}
}
