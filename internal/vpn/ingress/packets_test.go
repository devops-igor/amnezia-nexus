package ingress

import "github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"

// outbound wraps pkt in the queue envelope the production write boundary would
// produce for it right now, using the SAME stamper the ingress engine installs
// on the portal queue (Router.resolver + NewPacketStamper). A packet for an
// address the resolver does not currently authorize comes back unstamped,
// exactly as the write path would enqueue it, so a test cannot accidentally
// certify a stamping rule the production path does not apply.
func outbound(r *Router, pkt []byte) virtualtun.OutboundPacket {
	token, ok := r.resolver.NewPacketStamper()(pkt)
	return virtualtun.OutboundPacket{Payload: pkt, Token: token, Stamped: ok}
}
