package vpn

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// issue1178Fixture builds the production-shaped portal at the configured
// plaintext MTU with a forwarder route bound to the engine's real return path,
// so each regression drives admission -> client writer -> portal injection
// rather than a mock of it.
func issue1178Fixture(t *testing.T) (*Service, *forwarder.Forwarder, *IngressEngine) {
	t.Helper()
	svc, fwd, engine, resolver, _ := newSingleOwnerFixtureWithPortalTUN(t, virtualtun.Config{
		Name: "issue-1178-portal", MTU: virtualtun.DefaultMTU, InboundCapacity: 16,
	})
	requireDeterministicInboundQueue(t, engine)
	if err := resolver.Update(ingress.PeerOwnership{
		PeerPublicKey: "issue1178-peer", IP: netip.MustParseAddr("10.100.0.1"), ConnectionID: "c", UserID: "u",
	}); err != nil {
		t.Fatalf("resolver.Update: %v", err)
	}
	fwd.RegisterSessionWithReturnPath("issue1178-session", "issue1178-connection", "issue1178-peer", "10.100.0.1", 1, engine.returnPath)
	fwd.StartPumps(t.Context())
	t.Cleanup(fwd.StopPumps)
	return svc, fwd, engine
}

// issue1178TCPReply builds one IPv4/TCP reply carrying payload: a plain
// PSH|ACK data segment the shared segmenter may split, with no SYN, RST or
// URG flag that would make it unsegmentable.
func issue1178TCPReply(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	total := 20 + 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total)) // #nosec G115 -- bounded by the test payload
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)        // DF, no fragment offset
	pkt[8] = 64
	pkt[9] = 6
	src, dst := srcIP.As4(), dstIP.As4()
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], 1000)
	pkt[32] = 0x50 // data offset: 5 words (20 bytes)
	pkt[33] = 0x18 // PSH|ACK
	binary.BigEndian.PutUint16(pkt[34:36], 65535)
	copy(pkt[40:], payload)
	return pkt
}

// waitForPortalInbound waits until the portal has queued want inbound packets,
// or fails the test at the deadline.
func waitForPortalInbound(t *testing.T, engine *IngressEngine, want int) ReturnStatsSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		stats := engine.ReturnStats()
		if stats.TUN.InboundDepth >= want || time.Now().After(deadline) {
			return stats
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// issue1178DropConditions evaluates the drop conditions from one collected
// breakdown the way production health assessment does, with routing marked
// consistent so this test isolates the drop classification under test.
func issue1178DropConditions(drops DropCategoryBreakdown) []HealthCondition {
	return evaluateVirtualTUNAndDropConditions(quietVirtualTUN(), drops, RoutingConsistencyDiagnostics{IsConsistent: true}, 0)
}

// issue1178Health runs the production health evaluator over one breakdown with
// a healthy backend and consistent routing, isolating drop severities.
func issue1178Health(drops DropCategoryBreakdown) ForwarderHealthAssessment {
	return EvaluateForwarderHealth(true, true, QueuePressureDiagnostics{}, ForwardLatencyDiagnostics{}, drops, quietVirtualTUN(),
		nil, RoutingConsistencyDiagnostics{IsConsistent: true}, HandshakeFreshnessDiagnostics{},
		BackendsDiagnostics{HealthyCount: 1, TotalCount: 1, EligibilityKnown: true, EnabledCount: 1})
}

// TestOversizedBackendTCPReplyIsSegmentedAndDeliveredWithoutCritical covers
// issue #1178 requirement (a): a backend TCP reply above the portal MTU is
// segmented into portal-MTU pieces and delivered, with no injection error and
// no CRITICAL condition.
func TestOversizedBackendTCPReplyIsSegmentedAndDeliveredWithoutCritical(t *testing.T) {
	svc, fwd, engine := issue1178Fixture(t)
	svc.populateOperationalDiagnostics(&Status{})
	time.Sleep(250 * time.Millisecond)

	client := netip.MustParseAddr("10.100.0.1")
	remote := netip.MustParseAddr("93.184.216.34")
	payload := make([]byte, virtualtun.DefaultMTU-40+1) // one byte over the portal MTU
	for i := range payload {
		payload[i] = byte(i*7 + i/251)
	}
	reply := issue1178TCPReply(remote, client, 443, 45001, payload)
	if len(reply) != virtualtun.DefaultMTU+1 {
		t.Fatalf("precondition: reply is %d bytes, want %d", len(reply), virtualtun.DefaultMTU+1)
	}

	if err := fwd.RouteBackendToClient(1, reply, client.String()); err != nil {
		t.Fatalf("oversized backend TCP reply refused: %v", err)
	}
	stats := waitForPortalInbound(t, engine, 2)
	if stats.TUN.InboundDepth != 2 {
		t.Fatalf("portal inbound depth = %d, want 2 portal-MTU pieces (injection=%d oversized=%d)",
			stats.TUN.InboundDepth, stats.InjectionErrors, stats.OversizedReturns)
	}
	if stats.AcceptedPackets != 2 {
		t.Fatalf("accepted packets = %d, want 2 segmented pieces", stats.AcceptedPackets)
	}
	if stats.InjectionErrors != 0 {
		t.Fatalf("injection errors = %d, want 0: segmented pieces satisfy the portal MTU", stats.InjectionErrors)
	}
	if stats.OversizedReturns != 0 {
		t.Fatalf("oversized returns = %d, want 0: the reply was segmented, not refused", stats.OversizedReturns)
	}
	if got := fwd.DropsPacketTooLarge(); got != 0 {
		t.Fatalf("forwarder oversized drops = %d, want 0", got)
	}

	time.Sleep(250 * time.Millisecond)
	var status Status
	svc.populateOperationalDiagnostics(&status)
	d := status.DropCategories
	if d.ReturnInjectionErrors != 0 || d.ReturnPacketTooLarge != 0 || d.TotalDrops != 0 {
		t.Fatalf("delivery produced loss accounting: injection=%d oversized=%d total=%d",
			d.ReturnInjectionErrors, d.ReturnPacketTooLarge, d.TotalDrops)
	}
	if conds := issue1178DropConditions(d); hasCondition(conds, "drops", "CRITICAL") {
		t.Fatalf("segmented delivery raised a CRITICAL drop condition: %+v", conds)
	}
}

// TestNonSegmentableOversizedReplyIsBookedAsOversizedReturnWithoutCritical
// covers issue #1178 requirement (b): a reply above the portal MTU that cannot
// be segmented is booked as an oversized return against its producer, with
// ReturnInjectionErrors zero and no CRITICAL condition.
func TestNonSegmentableOversizedReplyIsBookedAsOversizedReturnWithoutCritical(t *testing.T) {
	svc, fwd, engine := issue1178Fixture(t)
	svc.populateOperationalDiagnostics(&Status{})
	time.Sleep(250 * time.Millisecond)

	client := netip.MustParseAddr("10.100.0.1")
	const size = 1500
	oversized := buildTestIPv4Packet(net.ParseIP("93.184.216.34"), net.ParseIP("10.100.0.1"), size) // UDP, above the portal MTU, within the queue budget
	if len(oversized) != size {
		t.Fatalf("precondition: reply is %d bytes, want %d", len(oversized), size)
	}

	if err := fwd.RouteBackendToClient(1, oversized, client.String()); !errors.Is(err, forwarder.ErrPacketTooLarge) {
		t.Fatalf("non-segmentable oversized reply: got %v, want ErrPacketTooLarge", err)
	}
	if got := fwd.DropsPacketTooLarge(); got != 1 {
		t.Fatalf("forwarder oversized drops = %d, want 1", got)
	}
	wantAttr := forwarder.OversizedReturnAttribution{BackendCount: 1, BackendMaxBytes: size}
	if got := fwd.OversizedReturnStats(); got != wantAttr {
		t.Fatalf("oversized attribution = %+v, want %+v", got, wantAttr)
	}
	stats := engine.ReturnStats()
	if stats.InjectionErrors != 0 || stats.OversizedReturns != 0 {
		t.Fatalf("forwarder-refused reply reached the injection hop: injection=%d oversized=%d",
			stats.InjectionErrors, stats.OversizedReturns)
	}

	time.Sleep(250 * time.Millisecond)
	var status Status
	svc.populateOperationalDiagnostics(&status)
	d := status.DropCategories
	if d.ReturnInjectionErrors != 0 {
		t.Fatalf("ReturnInjectionErrors = %d, want 0 for an oversized reply", d.ReturnInjectionErrors)
	}
	if d.ReturnPacketTooLarge != 1 || d.ReturnPacketTooLargeBackend != 1 || d.ReturnPacketTooLargeBackendMaxBytes != size {
		t.Fatalf("oversized return accounting = aggregate %d backend %d max %d, want 1/1/%d",
			d.ReturnPacketTooLarge, d.ReturnPacketTooLargeBackend, d.ReturnPacketTooLargeBackendMaxBytes, size)
	}
	if d.ReturnPacketTooLargeDirect != 0 || d.ReturnPacketTooLargePortal != 0 {
		t.Fatalf("oversized attribution leaked to another layer: direct=%d portal=%d",
			d.ReturnPacketTooLargeDirect, d.ReturnPacketTooLargePortal)
	}
	if d.ReturnTotalDrops != 1 || d.TotalDrops != 1 {
		t.Fatalf("loss conservation: return_total=%d total=%d, want 1/1", d.ReturnTotalDrops, d.TotalDrops)
	}
	assertLossConservation(t, d)
	if d.ReasonRates["return_packet_too_large"] <= 0 {
		t.Fatalf("return_packet_too_large rate = %v, want the measured drop rate", d.ReasonRates["return_packet_too_large"])
	}
	conds := issue1178DropConditions(d)
	if hasCondition(conds, "drops", "CRITICAL") {
		t.Fatalf("ordinary oversized return raised a CRITICAL drop condition: %+v", conds)
	}
	if assessment := issue1178Health(d); assessment.Status == HealthCritical {
		t.Fatalf("ordinary oversized return raised CRITICAL health: %+v", assessment.Conditions)
	}
}

// TestClosedPortalInjectionErrorStaysCritical covers issue #1178 requirement
// (c): a closed portal's InjectInbound failure is still an injection error and
// still produces the CRITICAL condition.
func TestClosedPortalInjectionErrorStaysCritical(t *testing.T) {
	svc, _, engine := issue1178Fixture(t)
	svc.populateOperationalDiagnostics(&Status{})
	time.Sleep(250 * time.Millisecond)

	if err := engine.portal.Close(); err != nil {
		t.Fatalf("portal.Close: %v", err)
	}
	packet := buildTestIPv4Packet(net.ParseIP("93.184.216.34"), net.ParseIP("10.100.0.1"), 60)
	if _, err := engine.writeReturnPacket("issue1178-peer", "10.100.0.1", packet); !errors.Is(err, virtualtun.ErrClosed) {
		t.Fatalf("closed-portal injection: got %v, want ErrClosed", err)
	}
	stats := engine.ReturnStats()
	if stats.InjectionErrors != 1 || stats.InjectionTunDrops != 0 {
		t.Fatalf("closed-portal injection counters = errors %d owned %d, want 1/0",
			stats.InjectionErrors, stats.InjectionTunDrops)
	}
	if stats.OversizedReturns != 0 {
		t.Fatalf("closed-portal failure was misclassified as oversized: %d", stats.OversizedReturns)
	}

	time.Sleep(250 * time.Millisecond)
	var status Status
	svc.populateOperationalDiagnostics(&status)
	d := status.DropCategories
	if d.ReturnInjectionErrors != 1 || d.ReturnPacketTooLarge != 0 {
		t.Fatalf("closed-portal accounting: injection errors %d oversized %d, want 1/0",
			d.ReturnInjectionErrors, d.ReturnPacketTooLarge)
	}
	assertLossConservation(t, d)
	conds := issue1178DropConditions(d)
	if !hasCondition(conds, "drops", "CRITICAL") {
		t.Fatalf("closed-portal injection failure did not stay CRITICAL: %+v", conds)
	}
	assessment := issue1178Health(d)
	if assessment.Status != HealthCritical || !hasCondition(assessment.Conditions, "drops", "CRITICAL") {
		t.Fatalf("closed-portal injection failure did not produce CRITICAL health: status=%s conditions=%+v",
			assessment.Status, assessment.Conditions)
	}
}

// TestDirectWriteOversizedReplyIsPortalPartitionNotInjectionError pins the
// portal-MTU gate classification at the injection hop itself: a reply written
// directly to the portal that exceeds its configured MTU is booked in the
// portal partition of return_packet_too_large, never as an injection error.
func TestDirectWriteOversizedReplyIsPortalPartitionNotInjectionError(t *testing.T) {
	svc, _, engine := issue1178Fixture(t)
	svc.populateOperationalDiagnostics(&Status{})
	time.Sleep(250 * time.Millisecond)

	// The portal fixture is configured at the production MTU; a reply one byte
	// larger is refused by the portal device itself.
	packet := buildTestIPv4Packet(net.ParseIP("93.184.216.34"), net.ParseIP("10.100.0.1"), virtualtun.DefaultMTU+1)
	if _, err := engine.writeReturnPacket("issue1178-peer", "10.100.0.1", packet); err == nil {
		t.Fatal("oversized direct write was accepted by the portal MTU gate")
	}
	stats := engine.ReturnStats()
	if stats.InjectionErrors != 0 {
		t.Fatalf("InjectionErrors = %d, want 0 for a portal MTU refusal", stats.InjectionErrors)
	}
	if stats.OversizedReturns != 1 || stats.OversizedMaxBytes != uint64(len(packet)) {
		t.Fatalf("portal oversized accounting = count %d max %d, want 1/%d",
			stats.OversizedReturns, stats.OversizedMaxBytes, len(packet))
	}

	time.Sleep(250 * time.Millisecond)
	var status Status
	svc.populateOperationalDiagnostics(&status)
	d := status.DropCategories
	if d.ReturnInjectionErrors != 0 {
		t.Fatalf("ReturnInjectionErrors = %d, want 0 for a portal MTU refusal", d.ReturnInjectionErrors)
	}
	if d.ReturnPacketTooLarge != 1 || d.ReturnPacketTooLargePortal != 1 || d.ReturnPacketTooLargePortalMaxBytes != uint64(len(packet)) {
		t.Fatalf("portal oversized accounting = aggregate %d portal %d max %d, want 1/1/%d",
			d.ReturnPacketTooLarge, d.ReturnPacketTooLargePortal, d.ReturnPacketTooLargePortalMaxBytes, len(packet))
	}
	if d.ReturnPacketTooLargeBackend != 0 || d.ReturnPacketTooLargeDirect != 0 {
		t.Fatalf("portal refusal leaked to a producer tally: backend=%d direct=%d",
			d.ReturnPacketTooLargeBackend, d.ReturnPacketTooLargeDirect)
	}
	if d.ReturnTotalDrops != 1 || d.TotalDrops != 1 {
		t.Fatalf("loss conservation: return_total=%d total=%d, want 1/1", d.ReturnTotalDrops, d.TotalDrops)
	}
	assertLossConservation(t, d)
	if hasCondition(issue1178DropConditions(d), "drops", "CRITICAL") {
		t.Fatalf("portal MTU refusal raised a CRITICAL drop condition: %+v", issue1178DropConditions(d))
	}
}
