package vpn

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

var errReturnDestination = errors.New("ingress engine: invalid return destination")

type returnCounters struct {
	injectionMu     sync.Mutex // keeps total/subset snapshot coherent
	accepted        atomic.Uint64
	malformed       atomic.Uint64
	unmapped        atomic.Uint64
	mismatch        atomic.Uint64
	injectionErrors atomic.Uint64
	// injectionTunDrops counts the subset of injectionErrors whose loss was
	// already accounted by the VirtualTUN inbound drop bucket. Only the
	// queue-full rejection of InjectInbound does that: ErrClosed drops
	// nothing, and ErrPacketTooLarge is recorded as an external device drop
	// outside the per-reason inbound buckets. Owning the overlap here is what
	// makes the diagnostics-side subtraction exact, instead of an unsound
	// subtraction of two unrelated aggregates.
	injectionTunDrops atomic.Uint64
	// oversizedReturns counts plaintext replies the portal refused because they
	// exceed its configured MTU. That is a size refusal at the client portal
	// MTU gate, not a correctness failure of the injection path, so it is
	// published as an oversized return (return_packet_too_large) and never as
	// return_injection_errors. oversizedMaxBytes is the largest refused size.
	oversizedReturns  atomic.Uint64
	oversizedMaxBytes atomic.Uint64
}

// recordOversizedReturn books one portal-MTU size refusal. The max is a
// high-water mark, so a later smaller refusal never hides a larger one.
func (c *returnCounters) recordOversizedReturn(size int) {
	c.oversizedReturns.Add(1)
	// #nosec G115 -- size is len(packet) from a validated slice, never negative.
	raiseAtomicUint64Max(&c.oversizedMaxBytes, uint64(size))
}

// raiseAtomicUint64Max stores n into c when it exceeds the current value.
func raiseAtomicUint64Max(c *atomic.Uint64, n uint64) {
	for {
		current := c.Load()
		if n <= current {
			return
		}
		if c.CompareAndSwap(current, n) {
			return
		}
	}
}

// ReturnStatsSnapshot describes plaintext submission to the client engine.
// Accepted counts queue admissions, not wire delivery. TUN includes bounded
// queue depths and reason-specific losses; forwarder route queues retain their
// existing separate queue/write counters. Do not sum these overlapping losses.
type ReturnStatsSnapshot struct {
	AcceptedPackets        uint64
	MalformedDrops         uint64
	UnmappedDrops          uint64
	OwnershipMismatchDrops uint64
	InjectionErrors        uint64
	// InjectionTunDrops is the subset of InjectionErrors already counted by
	// TUN.InboundDrops, owned at the injection site. NonTunInjectionErrors is
	// therefore InjectionErrors - InjectionTunDrops: exact rather than
	// approximated from unrelated inbound drop reasons.
	InjectionTunDrops uint64
	// OversizedReturns and OversizedMaxBytes report plaintext replies the
	// portal refused for exceeding its configured MTU. They are oversized
	// returns (return_packet_too_large), not injection errors: the refusal is
	// the portal MTU gate's capacity outcome, and it is attributed to the
	// portal hop because the rejecting layer does not know which producer
	// offered the reply.
	OversizedReturns  uint64
	OversizedMaxBytes uint64
	TUN               virtualtun.StatsSnapshot
}

func (e *IngressEngine) ReturnStats() ReturnStatsSnapshot {
	e.returnCounters.injectionMu.Lock()
	defer e.returnCounters.injectionMu.Unlock()
	var tun virtualtun.StatsSnapshot
	if e.portal != nil {
		tun = e.portal.Stats()
	}
	return ReturnStatsSnapshot{
		AcceptedPackets: e.returnCounters.accepted.Load(), MalformedDrops: e.returnCounters.malformed.Load(),
		UnmappedDrops: e.returnCounters.unmapped.Load(), OwnershipMismatchDrops: e.returnCounters.mismatch.Load(),
		InjectionErrors:   e.returnCounters.injectionErrors.Load(),
		InjectionTunDrops: e.returnCounters.injectionTunDrops.Load(),
		OversizedReturns:  e.returnCounters.oversizedReturns.Load(),
		OversizedMaxBytes: e.returnCounters.oversizedMaxBytes.Load(),
		TUN:               tun,
	}
}

// classifyForwarderReject folds the forwarder's production-filter rejections
// into the engine counters. The forwarder calls this for every packet it
// rejects BEFORE per-route handling; the mapping follows the single-owner
// rule documented on Forwarder.returnRejectClassifier — the forwarder's
// filter and this engine's write callback each own disjoint packet
// populations, so a packet is never counted twice:
//   - ReturnRejectedUnrouted -> UnmappedDrops (no route/writer existed);
//   - ReturnRejectedMalformed -> MalformedDrops (shape filter rejected it
//     before the write callback ran);
//   - ReturnRejectedMismatch -> OwnershipMismatchDrops (reply arrived on a
//     backend the route does not own).
func (e *IngressEngine) classifyForwarderReject(reason forwarder.ReturnRejectReason) {
	switch reason {
	case forwarder.ReturnRejectedUnrouted:
		e.returnCounters.unmapped.Add(1)
	case forwarder.ReturnRejectedMalformed:
		e.returnCounters.malformed.Add(1)
	case forwarder.ReturnRejectedMismatch:
		e.returnCounters.mismatch.Add(1)
	}
}

// writeReturnPacket sees only plaintext and durable ownership. The upstream
// engine alone chooses AllowedIPs, roaming endpoint, keys, indices and nonce.
//
// Classification contract (issue #389 rework 2): on the production return
// path the forwarder's filters reject unrouted/malformed/mismatched replies
// before invoking this callback and classify them via
// classifyForwarderReject, so the branches below are the direct-call
// fallback (and future non-forwarder callers), never a second count of a
// forwarder-rejected packet.
func (e *IngressEngine) writeReturnPacket(peerKey, assignedIP string, packet []byte) (int, error) {
	if _, ok := ingress.ParseIPv4Source(packet); !ok {
		e.returnCounters.malformed.Add(1)
		return 0, errReturnDestination
	}
	destination := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	owner, ok := e.resolver.Lookup(destination)
	if !ok {
		e.returnCounters.unmapped.Add(1)
		return 0, errReturnDestination
	}
	if destination.String() != assignedIP || owner.PeerPublicKey != peerKey {
		e.returnCounters.mismatch.Add(1)
		return 0, errReturnDestination
	}
	err := e.portal.InjectInbound(packet)
	if err != nil {
		if errors.Is(err, clientawg.ErrPacketTooLarge) {
			// The client portal's MTU gate refused a decrypted reply that is
			// larger than the client device can carry. That is a size refusal
			// at the portal boundary, not a correctness failure of the injection
			// path, so it is booked as an oversized return (return_packet_too_large,
			// portal partition) instead of return_injection_errors; ordinary
			// large traffic must not raise the critical injection alert
			// (issue #1178).
			e.returnCounters.recordOversizedReturn(len(packet))
			return 0, err
		}
		e.returnCounters.injectionMu.Lock()
		e.returnCounters.injectionErrors.Add(1)
		// ErrQueueFull is the only rejection the VirtualTUN already counted
		// in its inbound drop bucket, so it is the only overlap to own here.
		if errors.Is(err, virtualtun.ErrQueueFull) {
			e.returnCounters.injectionTunDrops.Add(1)
		}
		e.returnCounters.injectionMu.Unlock()
		return 0, err
	}
	e.returnCounters.accepted.Add(1)
	return len(packet), nil
}
