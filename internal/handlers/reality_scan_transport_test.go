package handlers

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// The real handler-owned SSH transport sees exactly the synthetic DNS answer
// and port 443. The fixture routes only that tuple to an owned loopback TLS
// listener; it never resolves the hostname or connects to the advertised IP.
func TestScanRealitySNIThroughSSH(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h, db, _ := setupTestHandlers(t)
	var httpRequests atomic.Int32
	tlsPeer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	tlsPeer.EnableHTTP2 = true
	tlsPeer.StartTLS()
	t.Cleanup(tlsPeer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(tlsPeer.Certificate())
	const approved = "example.com"
	selected := netip.MustParseAddr("2600::9")
	inventory, err := scanner.AdmitTargets([]string{approved}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	seen := make(chan netip.AddrPort, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		acceptRealityFixtureChannel(listener, cfg, netip.AddrPortFrom(selected, 443), tlsPeer.Listener.Addr().String(), seen)
	}()
	t.Cleanup(func() { _ = listener.Close(); <-exited })

	server := &models.Server{Name: "scan-ssh-fixture", Host: sshAddr.Addr().String(), SSHPort: int(sshAddr.Port()), SSHUser: "fixture", SSHPass: "fixture-credential"}
	server.ID, err = db.CreateServer(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(ctx, server.ID, gossh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
		Inventory: inventory, RootCAs: roots, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: 2 * time.Second,
		LookupIP: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			lookups++
			if network != "ip" || name != approved+"." {
				t.Errorf("unexpected lookup %q %q", network, name)
			}
			return []netip.Addr{selected}, nil
		},
	})
	if err != nil || report.Outcome != scanner.OutcomeMeasured || report.Scope != "ssh_tunneled_proximity" || len(report.Results) != 1 || report.Results[0].Status != "ok" {
		t.Fatalf("authorized tunneled measurement failed: report=%+v err=%v", report, err)
	}
	if lookups != 1 || len(seen) != 1 || (<-seen) != netip.AddrPortFrom(selected, 443) {
		t.Fatal("SSH did not get the exact admitted address, without a second DNS lookup")
	}
	if requests := httpRequests.Load(); requests != 0 {
		t.Fatalf("TLS-only scan made %d HTTP requests; redirects must not be reachable", requests)
	}
}

// A controlled DNS answer inside the IANA-reserved 3000::/5 block must be
// refused before any direct-tcpip channel open reaches the SSH peer.
func TestScanRealitySNIRejectsReservedIPv6BeforeSSHChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h, db, _ := setupTestHandlers(t)
	const approved = "reserved.example.test"
	reserved := netip.MustParseAddr("3001::9")
	inventory, err := scanner.AdmitTargets([]string{approved}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	var channelOpens atomic.Int32
	exited := serveRealitySSHFixture(listener, cfg, func(next gossh.NewChannel, _ realityChannelPacket) {
		channelOpens.Add(1)
		_ = next.Reject(gossh.Prohibited, "reserved destination must not be opened")
	})
	t.Cleanup(func() { _ = listener.Close(); <-exited })

	server := &models.Server{Name: "scan-ssh-fixture", Host: sshAddr.Addr().String(), SSHPort: int(sshAddr.Port()), SSHUser: "fixture", SSHPass: "fixture-credential"}
	server.ID, err = db.CreateServer(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(ctx, server.ID, gossh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
		Inventory: inventory, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: time.Second,
		LookupIP: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != approved+"." {
				t.Errorf("unexpected lookup %q %q", network, name)
			}
			return []netip.Addr{reserved}, nil
		},
	})
	if err != nil || report == nil || report.Outcome != scanner.OutcomeNoCompatibleTarget || len(report.Results) != 1 ||
		report.Results[0].Status != "rejected_destination" || report.Results[0].SampleCount != 0 {
		t.Fatalf("reserved IPv6 answer was not refused: report=%+v err=%v", report, err)
	}
	if n := channelOpens.Load(); n != 0 {
		t.Fatalf("reserved IPv6 answer caused %d SSH channel opens", n)
	}
}

// A candidate whose channel open outlives its own deadline must not close the
// scan-owned transport: the healthy next candidate still opens its own channel
// and produces a selectable ok row.
func TestScanRealitySNIStalledChannelKeepsHealthyCandidate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	h, db, _ := setupTestHandlers(t)
	tlsPeer := httptest.NewUnstartedServer(http.NotFoundHandler())
	tlsPeer.EnableHTTP2 = true
	tlsPeer.StartTLS()
	t.Cleanup(tlsPeer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(tlsPeer.Certificate())
	const slowDomain = "stalled.example.test"
	const goodDomain = "example.com"
	slowAddr := netip.MustParseAddr("2600::a")
	goodAddr := netip.MustParseAddr("2600::b")
	inventory, err := scanner.AdmitTargets([]string{slowDomain, goodDomain}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	var slowOpens, goodOpens atomic.Int32
	exited := serveRealitySSHFixture(listener, cfg, func(next gossh.NewChannel, packet realityChannelPacket) {
		if packet.Port != 443 {
			_ = next.Reject(gossh.Prohibited, "unexpected fixture port")
			return
		}
		switch packet.Host {
		case slowAddr.String():
			slowOpens.Add(1)
			// The peer never answers this channel open; it outlives the
			// candidate deadline while the shared transport stays alive.
		case goodAddr.String():
			goodOpens.Add(1)
			relayRealityFixtureChannel(next, tlsPeer.Listener.Addr().String())
		default:
			_ = next.Reject(gossh.Prohibited, "unexpected fixture host")
		}
	})
	t.Cleanup(func() { _ = listener.Close(); <-exited })

	server := &models.Server{Name: "scan-ssh-fixture", Host: sshAddr.Addr().String(), SSHPort: int(sshAddr.Port()), SSHUser: "fixture", SSHPass: "fixture-credential"}
	server.ID, err = db.CreateServer(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(ctx, server.ID, gossh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
		Inventory: inventory, Concurrency: 1, Timeout: 700 * time.Millisecond,
		RootCAs: roots, GeoDB: geodb.NewGeoDBFromRanges(nil),
		LookupIP: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" {
				t.Errorf("unexpected lookup family %q", network)
			}
			switch name {
			case slowDomain + ".":
				return []netip.Addr{slowAddr}, nil
			case goodDomain + ".":
				return []netip.Addr{goodAddr}, nil
			default:
				return nil, errors.New("unexpected fixture lookup")
			}
		},
	})
	if err != nil || report == nil {
		t.Fatalf("stalled channel scan did not return a report: %v", err)
	}
	if report.Outcome != scanner.OutcomePartial || len(report.Results) != 2 {
		t.Fatalf("outcome=%s results=%+v, want partial with two rows", report.Outcome, report.Results)
	}
	byDomain := map[string]scanner.ScanResult{}
	for _, row := range report.Results {
		byDomain[row.Domain] = row
	}
	healthy := byDomain[goodDomain]
	if healthy.Status != "ok" || !healthy.NegotiationMeasured || healthy.SampleCount != 1 {
		t.Fatalf("healthy candidate row = %+v, want one selectable ok measurement", healthy)
	}
	stalled := byDomain[slowDomain]
	if stalled.Status != "tls_failed" || stalled.SampleCount != 1 {
		t.Fatalf("stalled candidate row = %+v, want one failed attempt", stalled)
	}
	if slowOpens.Load() != 1 || goodOpens.Load() != 1 {
		t.Fatalf("channel opens slow=%d good=%d, want one each on the same transport", slowOpens.Load(), goodOpens.Load())
	}
}

// Whole-scan cancellation still closes the scan-owned transport and returns
// promptly while a channel open is unanswered.
func TestScanRealitySNICancelClosesStalledTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h, db, _ := setupTestHandlers(t)
	const slowDomain = "stalled.example.test"
	slowAddr := netip.MustParseAddr("2600::a")
	inventory, err := scanner.AdmitTargets([]string{slowDomain}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	opened := make(chan struct{}, 1)
	exited := serveRealitySSHFixture(listener, cfg, func(gossh.NewChannel, realityChannelPacket) {
		select {
		case opened <- struct{}{}:
		default:
		}
	})
	t.Cleanup(func() { _ = listener.Close(); <-exited })

	server := &models.Server{Name: "scan-ssh-fixture", Host: sshAddr.Addr().String(), SSHPort: int(sshAddr.Port()), SSHUser: "fixture", SSHPass: "fixture-credential"}
	server.ID, err = db.CreateServer(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(ctx, server.ID, gossh.FingerprintSHA256(signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	type scanResult struct {
		report *scanner.ScanReport
		err    error
	}
	done := make(chan scanResult, 1)
	go func() {
		report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
			Inventory: inventory, Concurrency: 1, Timeout: 10 * time.Second,
			GeoDB: geodb.NewGeoDBFromRanges(nil),
			LookupIP: func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{slowAddr}, nil
			},
		})
		done <- scanResult{report: report, err: err}
	}()
	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("SSH channel open never reached the fixture")
	}
	start := time.Now()
	cancel()
	select {
	case res := <-done:
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("canceled scan took %s to return", elapsed)
		}
		if res.err != nil || res.report == nil || res.report.Outcome != scanner.OutcomeFailed || len(res.report.Results) != 1 || res.report.Results[0].Status == "ok" {
			t.Fatalf("canceled scan result = %+v err=%v", res.report, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled scan did not return promptly")
	}
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("scan transport did not close after cancellation")
	}
}

type realityChannelPacket struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

func parseRealityChannelPacket(next gossh.NewChannel) (realityChannelPacket, bool) {
	packet := realityChannelPacket{}
	if next.ChannelType() != "direct-tcpip" || gossh.Unmarshal(next.ExtraData(), &packet) != nil {
		return packet, false
	}
	return packet, true
}

// serveRealitySSHFixture accepts one SSH transport and hands each well-formed
// direct-tcpip open to handle until the client closes the connection.
func serveRealitySSHFixture(listener net.Listener, cfg *gossh.ServerConfig, handle func(gossh.NewChannel, realityChannelPacket)) <-chan struct{} {
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		serverConn, channels, requests, err := gossh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer func() { _ = serverConn.Close() }()
		go gossh.DiscardRequests(requests)
		for next := range channels {
			packet, ok := parseRealityChannelPacket(next)
			if !ok {
				_ = next.Reject(gossh.Prohibited, "unexpected fixture channel")
				continue
			}
			handle(next, packet)
		}
	}()
	return exited
}

func relayRealityFixtureChannel(next gossh.NewChannel, upstream string) {
	channel, reqs, err := next.Accept()
	if err != nil {
		return
	}
	defer func() { _ = channel.Close() }()
	go gossh.DiscardRequests(reqs)
	peer, err := net.DialTimeout("tcp", upstream, time.Second)
	if err != nil {
		return
	}
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(peer, channel)
		_ = peer.Close()
	}()
	_, _ = io.Copy(channel, peer)
	_ = channel.Close()
	_ = peer.Close()
	<-done
}

func acceptRealityFixtureChannel(listener net.Listener, cfg *gossh.ServerConfig, want netip.AddrPort, upstream string, seen chan<- netip.AddrPort) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	server, channels, requests, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()
	go gossh.DiscardRequests(requests)
	newChannel, ok := <-channels
	if !ok {
		return
	}
	packet, ok := parseRealityChannelPacket(newChannel)
	if !ok || packet.Host != want.Addr().String() || packet.Port != uint32(want.Port()) {
		_ = newChannel.Reject(gossh.Prohibited, "unexpected fixture destination")
		return
	}
	seen <- want
	relayRealityFixtureChannel(newChannel, upstream)
}
