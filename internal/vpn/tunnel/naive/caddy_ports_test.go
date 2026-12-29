package naive

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
)

// caddyPortAllocAttempts bounds how many candidate ports the availability
// probe tries before reporting that none was free.
const caddyPortAllocAttempts = 20

// caddyPortFree checks that port is bindable on the wildcard interface for
// both TCP and UDP, which is what caddy binds for a site address such as
// 127.0.0.1:port. Probe sockets are closed immediately: the port is verified,
// never reserved, because caddy itself has to bind it afterwards.
func caddyPortFree(port int) error {
	addr := fmt.Sprintf(":%d", port)

	tcpProbe, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("tcp probe %s: %w", addr, err)
	}
	_ = tcpProbe.Close()

	udpProbe, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("udp probe %s: %w", addr, err)
	}
	_ = udpProbe.Close()

	return nil
}

// ephemeralCaddyPortCandidate asks the kernel for an ephemeral TCP port on the
// wildcard interface. The listener is closed straight away: the value is only
// a candidate that allocateCaddyPort verifies for both TCP and UDP.
func ephemeralCaddyPortCandidate() (int, error) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// allocateCaddyPort returns a port that caddyPortFree accepts, asking
// nextCandidate for each attempt and retrying when a candidate is occupied on
// either protocol. Ports listed in exclude are never returned, so caddy's proxy
// and HTTP redirect listeners cannot collide with each other.
func allocateCaddyPort(nextCandidate func() (int, error), attempts int, exclude ...int) (int, error) {
	var lastErr error
	for i := 0; i < attempts; i++ {
		port, err := nextCandidate()
		if err != nil {
			return 0, fmt.Errorf("generate candidate port: %w", err)
		}

		excluded := false
		for _, ex := range exclude {
			if port == ex {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}

		if err := caddyPortFree(port); err != nil {
			lastErr = err
			continue
		}
		return port, nil
	}
	return 0, fmt.Errorf("no port free for TCP and UDP after %d attempt(s) (last probe error: %v)", attempts, lastErr)
}

// findFreeCaddyPort returns a port accepted by caddyPortFree, for use as a
// control candidate in the allocator regressions.
func findFreeCaddyPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < caddyPortAllocAttempts; i++ {
		port, err := ephemeralCaddyPortCandidate()
		if err != nil {
			t.Fatalf("ephemeral candidate: %v", err)
		}
		if caddyPortFree(port) == nil {
			return port
		}
	}
	t.Fatal("could not find a port free for TCP and UDP")
	return 0
}

func TestCaddyPortFree_AcceptsFreePort(t *testing.T) {
	port := findFreeCaddyPort(t)

	if err := caddyPortFree(port); err != nil {
		t.Fatalf("caddyPortFree(%d) = %v, want nil", port, err)
	}

	// Independent control: the accepted port is really bindable on both
	// protocols after the probe sockets were closed.
	tcpLn, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatalf("accepted port %d is not bindable for TCP: %v", port, err)
	}
	_ = tcpLn.Close()

	udpConn, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatalf("accepted port %d is not bindable for UDP: %v", port, err)
	}
	_ = udpConn.Close()
}

func TestCaddyPortFree_RejectsOccupiedPorts(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		conn, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatalf("occupy UDP port: %v", err)
		}
		defer conn.Close()
		port := conn.LocalAddr().(*net.UDPAddr).Port

		err = caddyPortFree(port)
		if err == nil {
			t.Fatalf("caddyPortFree(%d) accepted a port occupied by UDP", port)
		}
		if !strings.Contains(err.Error(), "udp") {
			t.Fatalf("caddyPortFree(%d) error %q does not name the UDP probe", port, err)
		}
	})

	t.Run("tcp", func(t *testing.T) {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatalf("occupy TCP port: %v", err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port

		err = caddyPortFree(port)
		if err == nil {
			t.Fatalf("caddyPortFree(%d) accepted a port occupied by TCP", port)
		}
		if !strings.Contains(err.Error(), "tcp") {
			t.Fatalf("caddyPortFree(%d) error %q does not name the TCP probe", port, err)
		}
	})
}

func TestAllocateCaddyPort_RetriesPastOccupiedCandidates(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("occupy UDP port: %v", err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("occupy TCP port: %v", err)
	}
	defer tcpLn.Close()
	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port

	freePort := findFreeCaddyPort(t)

	candidates := []int{udpPort, tcpPort, freePort}
	consumed := 0
	next := func() (int, error) {
		if consumed >= len(candidates) {
			return 0, errors.New("candidate list exhausted")
		}
		port := candidates[consumed]
		consumed++
		return port, nil
	}

	got, err := allocateCaddyPort(next, len(candidates))
	if err != nil {
		t.Fatalf("allocateCaddyPort: %v", err)
	}
	if got != freePort {
		t.Fatalf("allocateCaddyPort returned %d, want the free candidate %d (occupied: udp %d, tcp %d)", got, freePort, udpPort, tcpPort)
	}
	if consumed != len(candidates) {
		t.Fatalf("allocator consumed %d candidate(s), want %d: it must retry past both occupied candidates", consumed, len(candidates))
	}

	t.Run("exhausted candidates fail", func(t *testing.T) {
		candidates = candidates[:2] // the occupied UDP and TCP candidates only
		consumed = 0
		if _, err := allocateCaddyPort(next, 2); err == nil {
			t.Fatal("allocateCaddyPort accepted an occupied candidate")
		}
	})

	t.Run("excluded port is skipped", func(t *testing.T) {
		excluded := findFreeCaddyPort(t)
		alternate := findFreeCaddyPort(t)
		for attempt := 0; alternate == excluded && attempt < caddyPortAllocAttempts; attempt++ {
			alternate = findFreeCaddyPort(t)
		}
		if alternate == excluded {
			t.Fatalf("could not find a free port other than %d", excluded)
		}

		list := []int{excluded, alternate}
		idx := 0
		got, err := allocateCaddyPort(func() (int, error) {
			if idx >= len(list) {
				return 0, errors.New("candidate list exhausted")
			}
			port := list[idx]
			idx++
			return port, nil
		}, len(list), excluded)
		if err != nil {
			t.Fatalf("allocateCaddyPort: %v", err)
		}
		if got != alternate {
			t.Fatalf("allocateCaddyPort returned %d, want %d (excluded %d)", got, alternate, excluded)
		}
		if idx != 2 {
			t.Fatalf("allocator consumed %d candidate(s), want 2", idx)
		}
	})
}
