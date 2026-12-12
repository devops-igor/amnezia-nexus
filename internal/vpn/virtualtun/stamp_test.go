package virtualtun

import (
	"bytes"
	"testing"
)

// stubAuthorizer returns a fixed token per source byte (the last byte of the
// packet), which lets a test assert that each packet was stamped from ITS OWN
// buffer rather than from a batch-level value.
func stubAuthorizer(tokens map[byte]AuthorizationToken) (Authorizer, *int) {
	calls := 0
	return func(packet []byte) (AuthorizationToken, bool) {
		calls++
		if len(packet) == 0 {
			return 0, false
		}
		token, ok := tokens[packet[len(packet)-1]]
		return token, ok
	}, &calls
}

// A2: every packet is stamped from the SAME buffer being written, at the
// write offset, and a batch of mixed sources carries one stamp per source —
// not one batch-level value.
func TestWrite_StampsEachPacketFromItsOwnBuffer(t *testing.T) {
	vt := mustNew(t, Config{})
	authorizer, calls := stubAuthorizer(map[byte]AuthorizationToken{0x01: 11, 0x02: 22})
	vt.SetAuthorizer(authorizer)

	// Two full buffers plus one with a write offset whose prefix must NOT be
	// what the authorizer sees.
	first := []byte{0xAA, 0xAA, 0x01}
	second := []byte{0xBB, 0xBB, 0x02}
	offsetBuf := append(bytes.Repeat([]byte{0xFF}, 4), 0x01)
	if n, err := vt.Write([][]byte{first, second, offsetBuf}, 0); err != nil || n != 3 {
		t.Fatalf("Write = (%d, %v), want (3, nil)", n, err)
	}
	if *calls != 3 {
		t.Fatalf("authorizer called %d times, want once per accepted packet", *calls)
	}
	if _, err := vt.Write([][]byte{offsetBuf}, 4); err != nil {
		t.Fatalf("offset write: %v", err)
	}

	wantTokens := []AuthorizationToken{11, 22, 11, 11}
	wantPayloads := [][]byte{first, second, offsetBuf, offsetBuf[4:]}
	for i := range wantTokens {
		entry, err := vt.ReceiveOutboundPacket()
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if !entry.Stamped || entry.Token != wantTokens[i] {
			t.Fatalf("entry %d = {token:%d stamped:%v}, want {token:%d stamped:true}", i, entry.Token, entry.Stamped, wantTokens[i])
		}
		if !bytes.Equal(entry.Payload, wantPayloads[i]) {
			t.Fatalf("entry %d payload %x, want %x (the packet outside the write offset)", i, entry.Payload, wantPayloads[i])
		}
	}
}

// A2: the stamp is captured at ACCEPTANCE and is immutable afterwards. A
// packet delayed in the queue keeps the incarnation it entered with even
// after the authorizer would answer differently — nothing restamps at
// dequeue.
func TestWrite_StampIsImmutableAcrossQueueDelay(t *testing.T) {
	vt := mustNew(t, Config{})
	if _, err := vt.Write([][]byte{{0x45, 0x02}}, 0); err != nil {
		t.Fatalf("unstamped write: %v", err)
	}
	vt.SetAuthorizer(func([]byte) (AuthorizationToken, bool) { return 7, true })
	if _, err := vt.Write([][]byte{{0x45, 0x01}}, 0); err != nil {
		t.Fatalf("stamped write: %v", err)
	}
	// The address is "withdrawn": the authorizer now refuses everything.
	vt.SetAuthorizer(func([]byte) (AuthorizationToken, bool) { return 0, false })

	first, err := vt.ReceiveOutboundPacket()
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if first.Stamped {
		t.Fatalf("packet accepted before any authorizer was installed came back stamped")
	}
	second, err := vt.ReceiveOutboundPacket()
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if !second.Stamped || second.Token != 7 {
		t.Fatalf("delayed packet = {token:%d stamped:%v}, want its acceptance stamp {token:7 stamped:true}", second.Token, second.Stamped)
	}
}

// A2: an unauthorizable packet is enqueued UNSTAMPED and counted exactly like
// any other packet — the write path neither drops it behind the consumer's
// back nor restamps it. The queue's non-blocking capacity/processed-count
// semantics are therefore unchanged.
func TestWrite_UnauthorizedPacketIsQueuedUnstamped(t *testing.T) {
	vt := mustNew(t, Config{OutboundCapacity: 1})
	vt.SetAuthorizer(func([]byte) (AuthorizationToken, bool) { return 0, false })

	if n, err := vt.Write([][]byte{{0x45, 0x01}, {0x45, 0x02}}, 0); err != nil || n != 2 {
		t.Fatalf("Write = (%d, %v), want (2, nil): accepted and dropped are both processed", n, err)
	}
	stats := vt.Stats()
	if stats.OutboundDepth != 1 || stats.OutboundQueueFullDrops != 1 {
		t.Fatalf("queue accounting changed: %+v", stats)
	}
	entry, err := vt.ReceiveOutboundPacket()
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if entry.Stamped || entry.Token != 0 {
		t.Fatalf("unauthorized packet = {token:%d stamped:%v}, want unstamped", entry.Token, entry.Stamped)
	}
}

// Backend/canary devices install no authorizer, so their packets stay exactly
// as they were: byte payloads with no stamp, unaffected consumers.
func TestWrite_WithoutAuthorizerLeavesPacketsUnstamped(t *testing.T) {
	vt := mustNew(t, Config{})
	if vt.HasAuthorizer() {
		t.Fatal("a freshly built device reports an authorizer")
	}
	if _, err := vt.Write([][]byte{{0x45}}, 0); err != nil {
		t.Fatalf("write: %v", err)
	}
	entry, err := vt.ReceiveOutboundPacket()
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if entry.Stamped || entry.Token != 0 || len(entry.Payload) != 1 {
		t.Fatalf("unstamped device produced %+v", entry)
	}
}

// The stamp and the payload travel as ONE value: a consumer cannot observe the
// payload without its stamp, which is what removes the metadata-free path.
func TestOutbound_HandsOutPayloadAndStampTogether(t *testing.T) {
	vt := mustNew(t, Config{})
	vt.SetAuthorizer(func([]byte) (AuthorizationToken, bool) { return 3, true })
	if _, err := vt.Write([][]byte{{0x45}}, 0); err != nil {
		t.Fatalf("write: %v", err)
	}
	entry, err := vt.ReceiveOutboundPacket()
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if entry.Token != 3 || !entry.Stamped || !bytes.Equal(entry.Payload, []byte{0x45}) {
		t.Fatalf("entry = %+v", entry)
	}
}
