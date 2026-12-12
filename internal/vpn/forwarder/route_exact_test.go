package forwarder

import (
	"errors"
	"testing"
)

// A3/A5: the conditional submission refuses to deliver a packet onto a route
// that was re-registered for a LATER incarnation of the same peer key and
// address. Resolving the route by key at dispatch would silently charge the
// successor for the predecessor's packet; the exact tuple makes that
// impossible.
func TestRouteClientToBackendExactRefusesReplacedRoute(t *testing.T) {
	f := NewForwarder(nil, "10.40.0.0/24")
	f.AttachBackendDevice(1, &dummyWriter{})
	f.AttachBackendDevice(2, &dummyWriter{})

	const peerKey = "peer-exact"
	pkt := clientPacket("10.40.0.2", 40000, "10.40.0.1", 40001)

	// First incarnation.
	if _, err := f.TryRegisterSessionWithLimit("sess-old", "conn-old", peerKey, "10.40.0.2", 1, 0, 0); err != nil {
		t.Fatalf("register first: %v", err)
	}
	if err := f.RouteClientToBackendExact(peerKey, "sess-old", "conn-old", "10.40.0.2", 1, pkt); err != nil {
		t.Fatalf("exact submission to the live route: %v", err)
	}

	// The peer is re-registered under the same key and address with a new
	// connection, session and backend (an ownership handoff).
	if _, err := f.TryRegisterSessionWithLimit("sess-new", "conn-new", peerKey, "10.40.0.2", 2, 0, 0); err != nil {
		t.Fatalf("register replacement: %v", err)
	}
	if err := f.RouteClientToBackendExact(peerKey, "sess-old", "conn-old", "10.40.0.2", 1, pkt); !errors.Is(err, ErrSessionNotRegistered) {
		t.Fatalf("submission for the replaced session = %v, want ErrSessionNotRegistered", err)
	}
	if err := f.RouteClientToBackendExact(peerKey, "sess-new", "conn-new", "10.40.0.2", 2, pkt); err != nil {
		t.Fatalf("exact submission to the replacement: %v", err)
	}

	// An unknown peer is still refused, exactly like the key-addressed path.
	if err := f.RouteClientToBackendExact("other-peer", "sess-new", "conn-new", "10.40.0.2", 2, pkt); !errors.Is(err, ErrSessionNotRegistered) {
		t.Fatalf("unknown peer = %v, want ErrSessionNotRegistered", err)
	}
}
