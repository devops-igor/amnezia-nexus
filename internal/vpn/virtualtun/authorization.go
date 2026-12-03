package virtualtun

// This file owns the outbound authorization envelope: the opaque per-packet
// stamp that binds a queued plaintext packet to the ownership incarnation that
// was in force when it crossed the TUN write boundary (issue #408).
//
// VirtualTUN itself stays ownership-neutral: it never defines, mints or
// interprets a token. It carries the value the consumer's Authorizer supplied,
// together with the payload, so the two cannot be separated downstream.

// AuthorizationToken is an opaque, engine-scoped authorization incarnation
// captured by an Authorizer at the outbound write boundary. Zero means "no
// authorization was captured"; a real token is always non-zero and is never
// reissued for a different incarnation within one engine lifetime.
type AuthorizationToken uint64

// OutboundPacket is one engine-written plaintext packet together with the
// authorization stamp captured when it was accepted into the outbound queue.
// Payload is a private copy owned by the receiver. Token/Stamped are the
// immutable result of the Authorizer call at acceptance; they are never
// recomputed at dequeue.
type OutboundPacket struct {
	Payload []byte
	// Token is the authorization incarnation captured at acceptance.
	Token AuthorizationToken
	// Stamped reports whether an Authorizer authorized this packet at
	// acceptance. A false value is a packet that was NOT authorized when it
	// entered the queue (or a device built without an Authorizer), and the
	// consumer must treat it as unattributable rather than falling back to
	// the current owner.
	Stamped bool
}

// Authorizer captures the authorization in force for one outbound packet. It
// is called with the exact packet bytes being accepted (already trimmed to the
// write offset), and must answer from ONE authorization-state read: the owner
// and the token it reports are one observation, not two.
//
// It never blocks on the queue, never performs I/O and never takes a lock the
// upstream writer needs; it is called on the engine's TUN write path.
type Authorizer func(packet []byte) (AuthorizationToken, bool)

// SetAuthorizer installs the outbound authorization stamper (see Authorizer).
// Install it before the device is used: the portal engine does so at
// construction, before its receive loop starts. A nil authorizer removes the
// stamping step, which is the state of every non-portal device.
//
// It takes the lifecycle write lock, so it can never interleave with a
// concurrent Write's stamp-and-enqueue (a Write either observes the previous
// authorizer for a whole packet or this one).
func (t *VirtualTUN) SetAuthorizer(fn Authorizer) {
	if t == nil {
		return
	}
	t.closeMu.Lock()
	t.authorizer = fn
	t.closeMu.Unlock()
}

// HasAuthorizer reports whether an outbound stamper is installed. It exists so
// a test can assert that the portal device it is driving really does stamp
// from the production wiring rather than assuming it.
func (t *VirtualTUN) HasAuthorizer() bool {
	if t == nil {
		return false
	}
	t.closeMu.RLock()
	defer t.closeMu.RUnlock()
	return t.authorizer != nil
}

// ReceiveOutboundPacket blocks until one engine-written packet is available
// and returns it with its authorization stamp; ownership of the returned
// Payload passes to the caller. The stamp is exactly what the write boundary
// captured and is never recomputed here. When the device is closed it
// unblocks and returns ErrClosed. Because Close drains the queues before
// unblocking waiters, ReceiveOutboundPacket never races a packet away from
// shutdown accounting: after Close returns it always fails with ErrClosed.
func (t *VirtualTUN) ReceiveOutboundPacket() (OutboundPacket, error) {
	select {
	case pkt, ok := <-t.outPackets:
		if !ok {
			// Unreachable today: the packet channels are never
			// closed; guarded for safety.
			return OutboundPacket{}, ErrClosed
		}
		return pkt, nil
	case <-t.closed:
		// Close drains the queues while holding the lifecycle write
		// lock and only then closes the wakeup channel, so no
		// packet can remain here.
		return OutboundPacket{}, ErrClosed
	}
}
