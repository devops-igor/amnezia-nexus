package forwarder

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

// TestRefusalSinkNATPortExhaustionInheritsNoHostTuple is the regression for the
// intermittent shard failure of TestRefusalSinkNATPortExhaustion.
//
// The control used to ask direct egress for a one-port pool at the fixed host port
// 50100. Direct egress takes exclusive kernel ownership of that tuple with a
// wildcard bind, and 50100 sits inside the range the kernel also assigns as the
// local port of ordinary sockets (32768-60999 by default). When a concurrent
// package of the same race shard, or any socket the kernel allocated, held that
// tuple at the moment the case ran, the single-port pool had no second candidate:
// reservation failed with EADDRINUSE, the allocator reported ErrNATPortExhaustion,
// and the case failed on its FIRST packet in 0.00s - the exhaustion it exists to
// create only on its second packet had been inherited from the host.
//
// The regression reproduces that inherited state deterministically: it takes the
// tuple itself (or leaves it owned, if the host already holds it), then runs the
// real case. With the fixed fixture the case's pool port is taken from below the
// kernel's range, so the foreign owner is irrelevant and the case reaches its own
// second-packet refusal; on the previous fixture the first packet is refused.
func TestRefusalSinkNATPortExhaustionInheritsNoHostTuple(t *testing.T) {
	// The port the fixture used to request; it is TCP because the control's flows are.
	const inheritedPort = 50100

	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4zero, Port: inheritedPort})
	switch {
	case err == nil:
		t.Cleanup(func() { _ = ln.Close() })
		t.Logf("holding host tuple tcp/%d for the duration of the case", inheritedPort)
	case isAddrInUse(err):
		// Someone else owns the tuple right now: the inherited state the case must
		// survive, without this test having to hold anything.
		t.Logf("host tuple tcp/%d is already owned by another socket; running the case as is", inheritedPort)
	default:
		t.Fatalf("occupy host tuple tcp/%d: %v", inheritedPort, err)
	}

	// Invoke the case itself so the regression drives the bytes CI runs rather than a
	// copy that could drift from them.
	TestRefusalSinkNATPortExhaustion(t)
}

// isAddrInUse reports whether a bind failed because the tuple already belongs to
// another local socket.
func isAddrInUse(err error) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		return false
	}
	var errno syscall.Errno
	if !errors.As(opErr.Err, &errno) {
		return false
	}
	return errno == syscall.EADDRINUSE
}
