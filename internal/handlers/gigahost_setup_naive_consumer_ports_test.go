//go:build with_utls

package handlers

// Port bookkeeping for the Naive consumer fixture's Caddy site.
//
// This is separate because it is a small, self-contained decision with a real failure
// mode of its own: the fixture hands Caddy two port numbers that it drew by binding :0
// and closing again, and nothing holds those numbers until Caddy binds them. See
// pickNaiveConsumerPorts for the collision that produces, and
// TestNaiveConsumerPortsNeverCollide for the deterministic proof that it is refused.

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

// naiveConsumerPortAttempts bounds how many times pickNaiveConsumerPorts redraws before
// giving up. Each rejected draw is a distinct number, so this only bounds a case that is
// already astronomically unlikely; exhausting it fails loudly instead of handing Caddy a
// port it cannot bind.
const naiveConsumerPortAttempts = 32

// naiveConsumerDistinctPorts draws the proxy and http ports Caddy is configured with,
// guaranteeing they differ from each other and from the origin's live port.
func naiveConsumerDistinctPorts(t *testing.T, originPort int) (proxyPort, httpPort int) {
	t.Helper()
	proxyPort, httpPort, err := pickNaiveConsumerPorts(originPort, func() int {
		return freeNaiveConsumerPort(t)
	})
	if err != nil {
		t.Fatalf("draw distinct loopback ports for the Caddy site: %v", err)
	}
	return proxyPort, httpPort
}

// pickNaiveConsumerPorts chooses the proxy and http ports, redrawing whenever a draw
// would collide.
//
// A free-port reservation cannot promise distinctness on its own. Drawing a port means
// binding :0, reading the assigned number and closing it again, so nothing holds the
// number between the draw and Caddy's own bind. Two consecutive draws can therefore
// return the same number, and Caddy then refuses the config outright - "scheme and port
// violate convention", exit 1 before it ever listens - because http_port would equal the
// site's own port. Measured against the shipped Caddy build on this host: 8 such pairs
// in 50,000 draws.
//
// The origin's port cannot arrive this way (the kernel does not reissue a port that is
// held, and the origin listener holds its own for the whole test - 0 collisions in the
// same 50,000), but the check costs nothing and it is not this function's job to rely on
// that absence.
//
// `draw` is a parameter rather than a direct call so the collision cases can be exercised
// deterministically instead of waited for.
func pickNaiveConsumerPorts(originPort int, draw func() int) (proxyPort, httpPort int, err error) {
	for attempt := 0; attempt < naiveConsumerPortAttempts; attempt++ {
		proxyPort = draw()
		if proxyPort == originPort {
			continue
		}
		httpPort = draw()
		if httpPort == originPort || httpPort == proxyPort {
			continue
		}
		return proxyPort, httpPort, nil
	}
	return proxyPort, httpPort, fmt.Errorf(
		"no distinct port pair in %d attempts (last proxy=%d http=%d origin=%d)",
		naiveConsumerPortAttempts, proxyPort, httpPort, originPort)
}

// freeNaiveConsumerPort reserves and releases a loopback port.
func freeNaiveConsumerPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("release loopback port: %v", err)
	}
	return port
}

// TestNaiveConsumerPortsNeverCollide is the regression test for the startup failure the
// fixture used to inherit from its own port bookkeeping.
//
// The fixture hands Caddy two numbers drawn by binding :0 and closing again, and nothing
// holds them until Caddy binds. When the two draws return the same number, the Caddyfile
// asks for http_port == the site's own port, and the shipped Caddy build refuses it:
//
//	adapting config using caddyfile: server block 0, key 0 (https://127.0.0.1:N):
//	determining listener address: [https://127.0.0.1:N] scheme and port violate convention
//
// and exits 1 before it ever listens. The readiness wait then reports "process exited
// before it became ready ... exit status 1", which reads as a broken site rather than the
// port-draw accident it is, and it takes down whichever test drew the collision.
//
// The draws here are scripted rather than taken from the kernel, so the collision is
// exercised deterministically instead of one run in a few thousand. The control is the
// common case with no collision at all, which must return exactly the drawn pair.
func TestNaiveConsumerPortsNeverCollide(t *testing.T) {
	const originPort = 41000

	scripted := func(t *testing.T, ports ...int) func() int {
		t.Helper()
		remaining := ports
		return func() int {
			if len(remaining) == 0 {
				t.Fatal("the fixture asked for more ports than the script provides")
			}
			next := remaining[0]
			remaining = remaining[1:]
			return next
		}
	}

	t.Run("duplicate-draw-is-redrawn", func(t *testing.T) {
		// proxy=41001, http=41001 collides, so both are redrawn: proxy=41002,
		// and http needs one more draw, which the script supplies as 41003.
		proxyPort, httpPort, err := pickNaiveConsumerPorts(originPort,
			scripted(t, 41001, 41001, 41002, 41003))
		if err != nil {
			t.Fatalf("pick ports: %v", err)
		}
		if proxyPort == httpPort {
			t.Fatalf("ports = (%d, %d): http_port still equals the site's own port, which is "+
				"exactly the Caddyfile Caddy refuses", proxyPort, httpPort)
		}
		if proxyPort != 41002 || httpPort != 41003 {
			t.Fatalf("ports = (%d, %d), want (41002, 41003) after rejecting the duplicate pair",
				proxyPort, httpPort)
		}
	})

	t.Run("draw-of-the-origin-port-is-redrawn", func(t *testing.T) {
		// The origin holds 41000 for the whole test, so a draw of it can never be bound.
		proxyPort, httpPort, err := pickNaiveConsumerPorts(originPort,
			scripted(t, originPort, 41005, 41006))
		if err != nil {
			t.Fatalf("pick ports: %v", err)
		}
		if proxyPort == originPort || httpPort == originPort {
			t.Fatalf("ports = (%d, %d), one of which is the origin's held port %d",
				proxyPort, httpPort, originPort)
		}
		if proxyPort != 41005 || httpPort != 41006 {
			t.Fatalf("ports = (%d, %d), want (41005, 41006)", proxyPort, httpPort)
		}
	})

	// The control: with no collision the drawn pair is returned unchanged, so the
	// rejections above are about colliding draws and not about redrawing generally.
	t.Run("distinct-draws-pass-through", func(t *testing.T) {
		proxyPort, httpPort, err := pickNaiveConsumerPorts(originPort,
			scripted(t, 41007, 41008))
		if err != nil {
			t.Fatalf("pick ports: %v", err)
		}
		if proxyPort != 41007 || httpPort != 41008 {
			t.Fatalf("ports = (%d, %d), want the drawn pair (41007, 41008)", proxyPort, httpPort)
		}
	})

	// The bound: a draw that can never satisfy the constraint fails loudly instead of
	// looping forever or returning a pair Caddy cannot bind.
	t.Run("unresolvable-draw-fails-loudly", func(t *testing.T) {
		proxyPort, httpPort, err := pickNaiveConsumerPorts(originPort, func() int {
			return originPort
		})
		if err == nil {
			t.Fatalf("a draw that only ever returns the origin's port must fail, got (%d, %d)",
				proxyPort, httpPort)
		}
		if !strings.Contains(err.Error(), "no distinct port pair") ||
			!strings.Contains(err.Error(), "origin=41000") {
			t.Fatalf("the failure must name the reason and the origin port, got: %v", err)
		}
	})
}
