package forwarder

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// backendSegmentPayload returns deterministic bytes so a delivered stream can
// be compared with what the remote endpoint sent.
func backendSegmentPayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*13 + i/251)
	}
	return p
}

// waitForCapturedPackets waits until the capture return path holds want
// packets, or the deadline passes, and returns what was captured.
func waitForCapturedPackets(t *testing.T, c *testCaptureReturnPath, want int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := c.getPackets()
		if len(got) >= want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// backendReturnFixture registers one peer route whose return path captures every
// packet the client pump writes, with the pumps running.
func backendReturnFixture(t *testing.T, client string) (*Forwarder, *testCaptureReturnPath) {
	t.Helper()
	f := NewForwarder(nil, "10.100.0.0/16", 8)
	capPath := newTestCaptureReturnPath()
	if _, err := f.TryRegisterSessionWithReturnPath("s", "c", "peer", client, 7, 0, 0, capPath.path); err != nil {
		t.Fatalf("register session: %v", err)
	}
	f.StartPumps(t.Context())
	t.Cleanup(f.StopPumps)
	return f, capPath
}

// TestBackendOversizedTCPReplyIsSegmentedIntoPortalMTUPieces is the repair
// oracle for issue #1178: a backend TCP reply above the client portal MTU is
// split by the shared segmenter into portal-MTU pieces and delivered, so the
// portal MTU gate no longer refuses the reply as an injection failure. The
// assertions are on the delivered pieces: their size, their TCP sequence and
// flag placement, and the reassembled payload.
func TestBackendOversizedTCPReplyIsSegmentedIntoPortalMTUPieces(t *testing.T) {
	const remotePort, clientPort = uint16(443), uint16(45001)
	remote := netip.MustParseAddr("198.51.100.20")
	client := netip.MustParseAddr("10.100.0.2")

	for _, tc := range []struct {
		name       string
		payloadLen int
		wantPieces int
	}{
		{"exactly_portal_mtu", virtualtun.DefaultMTU - 40, 1},
		{"one_byte_over_portal_mtu", virtualtun.DefaultMTU - 39, 2},
		{"at_queue_budget_tcp_reply", MaxClientQueuePacketBytes - 40, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, capPath := backendReturnFixture(t, client.String())
			payload := backendSegmentPayload(tc.payloadLen)
			reply := buildTestIPv4TCPPacket(remote, client, remotePort, clientPort, 0x18 /* PSH|ACK */, payload)

			if err := f.RouteBackendToClient(7, reply, client.String()); err != nil {
				t.Fatalf("backend reply refused: %v", err)
			}
			pkts := waitForCapturedPackets(t, capPath, tc.wantPieces)
			if len(pkts) != tc.wantPieces {
				t.Fatalf("delivered %d piece(s), want %d (frame %d bytes, portal MTU %d)",
					len(pkts), tc.wantPieces, len(reply), virtualtun.DefaultMTU)
			}

			var reassembled []byte
			nextSeq := uint32(1000) // buildTestIPv4TCPPacket starts at sequence 1000.
			for i, p := range pkts {
				if len(p) > virtualtun.DefaultMTU {
					t.Fatalf("piece %d is %d bytes, above the %d byte portal MTU", i, len(p), virtualtun.DefaultMTU)
				}
				if len(p) < 40 || p[0]>>4 != 4 || p[9] != 6 {
					t.Fatalf("piece %d is not IPv4/TCP: % X", i, p[:min(len(p), 4)])
				}
				if total := int(binary.BigEndian.Uint16(p[2:4])); total != len(p) {
					t.Fatalf("piece %d declares total length %d but carries %d bytes", i, total, len(p))
				}
				if got := netip.AddrFrom4([4]byte{p[12], p[13], p[14], p[15]}); got != remote {
					t.Fatalf("piece %d source %s, want %s", i, got, remote)
				}
				if got := netip.AddrFrom4([4]byte{p[16], p[17], p[18], p[19]}); got != client {
					t.Fatalf("piece %d destination %s, want %s", i, got, client)
				}
				if got := binary.BigEndian.Uint16(p[20:22]); got != remotePort {
					t.Fatalf("piece %d source port %d, want %d", i, got, remotePort)
				}
				if got := binary.BigEndian.Uint16(p[22:24]); got != clientPort {
					t.Fatalf("piece %d destination port %d, want %d", i, got, clientPort)
				}
				doff := int(p[32]>>4) * 4
				if doff < 20 || 20+doff > len(p) {
					t.Fatalf("piece %d TCP data offset %d is invalid", i, doff)
				}
				if got := binary.BigEndian.Uint32(p[24:28]); got != nextSeq {
					t.Fatalf("piece %d sequence %d, want %d", i, got, nextSeq)
				}
				nextSeq += uint32(len(p) - 20 - doff) // #nosec G115 -- bounded by the test payload size.
				last := i == len(pkts)-1
				if p[33]&0x10 == 0 {
					t.Fatalf("piece %d lost the ACK flag: %#02x", i, p[33])
				}
				if last && p[33]&0x08 == 0 {
					t.Fatalf("last piece %d lost the PSH flag: %#02x", i, p[33])
				}
				if !last && p[33]&0x08 != 0 {
					t.Fatalf("piece %d set PSH before the end of the reply: %#02x", i, p[33])
				}
				reassembled = append(reassembled, p[20+doff:]...)
			}
			if !bytes.Equal(reassembled, payload) {
				t.Fatalf("delivered payload differs from what the remote endpoint sent: got %d bytes, want %d",
					len(reassembled), len(payload))
			}
			if got := f.DropsPacketTooLarge(); got != 0 {
				t.Fatalf("oversized drops = %d, want 0: every piece fits the portal MTU", got)
			}
			if got := f.OversizedReturnStats(); got != (OversizedReturnAttribution{}) {
				t.Fatalf("oversized attribution = %+v, want zero", got)
			}
		})
	}
}

// TestSegmentedBackendReplyKeepsFrameFlowEvidenceConserving proves that
// splitting a reply into portal-MTU pieces does not multiply its per-flow
// evidence: one matched reply is still one admitted and one delivered return,
// and the two pieces both reach the client writer.
func TestSegmentedBackendReplyKeepsFrameFlowEvidenceConserving(t *testing.T) {
	fwd, capPath, peer, sessionID := proxyReturnFixture(t, 8)
	const remote, remotePort, clientPort = "5.5.5.5", uint16(443), uint16(44000)

	if err := fwd.RouteClientToBackend(peer, buildTestIPv4TCPPacket(
		netip.MustParseAddr("10.100.0.7"), netip.MustParseAddr(remote),
		clientPort, remotePort, 0x02, nil)); err != nil {
		t.Fatalf("client dispatch: %v", err)
	}
	reply := buildTestIPv4TCPPacket(
		netip.MustParseAddr(remote), netip.MustParseAddr("10.100.0.7"),
		remotePort, clientPort, 0x18, backendSegmentPayload(virtualtun.DefaultMTU-40+1))
	if err := fwd.RouteBackendToClient(31, reply, "10.100.0.7"); err != nil {
		t.Fatalf("oversized backend reply refused: %v", err)
	}

	flow := waitReturn(t, fwd, sessionID, remote, remotePort, func(f SessionFlow) bool {
		return f.ReturnDelivered > 0
	})
	if flow.ReturnMatched != 1 || flow.ReturnAdmitted != 1 || flow.ReturnDelivered != 1 || flow.ReturnDropped != 0 || flow.ReturnFailed != 0 {
		t.Fatalf("flow evidence = matched %d / admitted %d / delivered %d / dropped %d / failed %d, want 1/1/1/0/0",
			flow.ReturnMatched, flow.ReturnAdmitted, flow.ReturnDelivered, flow.ReturnDropped, flow.ReturnFailed)
	}
	assertReturnConserves(t, flow, true)
	if got := len(capPath.getPackets()); got != 2 {
		t.Fatalf("client writer received %d piece(s), want 2", got)
	}
	if got := fwd.DropsPacketTooLarge(); got != 0 {
		t.Fatalf("oversized drops = %d, want 0", got)
	}
}

// TestBackendOversizedNonSegmentableReplyIsBookedForBackendProducer covers the
// replies that still exceed the portal MTU and cannot be segmented: UDP, a TCP
// shape the segmenter refuses, and a frame above the queue budget. Each is
// booked once against the backend producer, never queued and never offered to
// the client path.
func TestBackendOversizedNonSegmentableReplyIsBookedForBackendProducer(t *testing.T) {
	remote := netip.MustParseAddr("198.51.100.20")
	client := netip.MustParseAddr("10.100.0.2")

	for _, tc := range []struct {
		name  string
		build func() []byte
	}{
		{"udp_cannot_be_segmented", func() []byte {
			return buildTestIPv4UDPPacket(remote, client, 53, 45001, backendSegmentPayload(1400))
		}},
		{"tcp_syn_with_payload", func() []byte {
			return buildTestIPv4TCPPacket(remote, client, 443, 45001, 0x02, backendSegmentPayload(virtualtun.DefaultMTU-39))
		}},
		{"tcp_over_queue_budget", func() []byte {
			return buildTestIPv4TCPPacket(remote, client, 443, 45001, 0x18, backendSegmentPayload(MaxClientQueuePacketBytes-39))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, capPath := backendReturnFixture(t, client.String())
			packet := tc.build()
			if len(packet) <= virtualtun.DefaultMTU {
				t.Fatalf("precondition: reply is %d bytes, must exceed the %d byte portal MTU",
					len(packet), virtualtun.DefaultMTU)
			}

			if err := f.RouteBackendToClient(7, packet, client.String()); !errors.Is(err, ErrPacketTooLarge) {
				t.Fatalf("backend oversized reply: got %v, want ErrPacketTooLarge", err)
			}
			if got := f.DropsPacketTooLarge(); got != 1 {
				t.Fatalf("oversized drop count = %d, want 1", got)
			}
			want := OversizedReturnAttribution{BackendCount: 1, BackendMaxBytes: uint64(len(packet))}
			if got := f.OversizedReturnStats(); got != want {
				t.Fatalf("oversized attribution = %+v, want %+v", got, want)
			}
			if got := len(capPath.getPackets()); got != 0 {
				t.Fatalf("%d oversized frame(s) reached the client return path", got)
			}
			if queue, ok := f.GetClientPacketChannel("peer"); !ok || len(queue) != 0 {
				t.Fatalf("oversized frame was queued: queue ok=%t len=%d", ok, len(queue))
			}
		})
	}
}

// TestDirectWANNonSegmentableOversizedReplyIsBookedForDirectProducer covers the
// direct WAN path for a reply above the portal MTU in the 1421..1500 range that
// the segmenter cannot split (UDP): it is refused once and attributed to the
// direct producer, and a reply at the portal MTU is still delivered whole.
func TestDirectWANNonSegmentableOversizedReplyIsBookedForDirectProducer(t *testing.T) {
	const clientPort, remotePort = uint16(45000), uint16(53)
	client := netip.MustParseAddr("10.100.0.2")
	remote := netip.MustParseAddr("93.184.216.34")
	hostWAN := netip.MustParseAddr("203.0.113.50")
	wanDev := newMockPacketDev()

	f, capPath := backendReturnFixture(t, client.String())
	dem := NewDirectEgressManager(DirectEgressConfig{HostWANIP: hostWAN, WANDevice: wanDev}, f)
	t.Cleanup(func() { _ = dem.Close() })

	// A client UDP packet allocates the direct NAT mapping the reply must match.
	if err := dem.RouteUDPDirect("peer", buildTestIPv4UDPPacket(client, remote, clientPort, remotePort, []byte("q")), capPath.path); err != nil {
		t.Fatalf("RouteUDPDirect: %v", err)
	}
	wanPkts := wanDev.getPackets()
	if len(wanPkts) != 1 {
		t.Fatalf("expected 1 forwarded WAN packet, got %d", len(wanPkts))
	}
	natPort := binary.BigEndian.Uint16(wanPkts[0][20:22])

	oversized := buildTestIPv4UDPPacket(remote, hostWAN, remotePort, natPort, backendSegmentPayload(1400))
	if len(oversized) <= virtualtun.DefaultMTU || len(oversized) > MaxClientQueuePacketBytes {
		t.Fatalf("precondition: reply is %d bytes, want above %d and within the %d queue bound",
			len(oversized), virtualtun.DefaultMTU, MaxClientQueuePacketBytes)
	}
	if err := dem.HandleWANReply(oversized); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("direct oversized UDP reply: got %v, want ErrPacketTooLarge", err)
	}
	if got := len(capPath.getPackets()); got != 0 {
		t.Fatalf("%d oversized direct frame(s) reached the client return path", got)
	}
	if got := f.DropsPacketTooLarge(); got != 1 {
		t.Fatalf("oversized drop count = %d, want 1", got)
	}
	want := OversizedReturnAttribution{DirectCount: 1, DirectMaxBytes: uint64(len(oversized))}
	if got := f.OversizedReturnStats(); got != want {
		t.Fatalf("oversized attribution = %+v, want %+v", got, want)
	}
	if got := dem.DirectDrops(); got != 1 {
		t.Fatalf("direct drop count = %d, want exactly 1 for the refused frame", got)
	}

	// Positive control: the same flow's reply at the portal MTU is delivered
	// whole, so the refusal above is the size gate and not the NAT lookup.
	atMTU := buildTestIPv4UDPPacket(remote, hostWAN, remotePort, natPort, backendSegmentPayload(virtualtun.DefaultMTU-20-8))
	if len(atMTU) != virtualtun.DefaultMTU {
		t.Fatalf("precondition: control reply is %d bytes, want %d", len(atMTU), virtualtun.DefaultMTU)
	}
	if err := dem.HandleWANReply(atMTU); err != nil {
		t.Fatalf("control reply at the portal MTU refused: %v", err)
	}
	if got := len(capPath.getPackets()); got != 1 {
		t.Fatalf("control reply delivery count = %d, want 1", got)
	}
}
