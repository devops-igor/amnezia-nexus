package handlers

import (
	"context"
	"crypto/x509"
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
	selected := netip.MustParseAddr("3001::9")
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
	var packet struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if newChannel.ChannelType() != "direct-tcpip" || gossh.Unmarshal(newChannel.ExtraData(), &packet) != nil ||
		packet.Host != want.Addr().String() || packet.Port != uint32(want.Port()) {
		_ = newChannel.Reject(gossh.Prohibited, "unexpected fixture destination")
		return
	}
	seen <- want
	channel, reqs, err := newChannel.Accept()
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
