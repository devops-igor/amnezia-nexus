package handlers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// The handler-owned SSH measurement publishes the new retry outcome
// unchanged: a transient generic peer alert on the X25519 retry is an
// inconclusive failed row, not a definitive curve rejection.
func TestScanRealitySNITransientPeerAlertReport(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	h, db, _ := setupTestHandlers(t)

	tlsPeer := httptest.NewUnstartedServer(http.NotFoundHandler())
	tlsPeer.EnableHTTP2 = true
	tlsPeer.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS13,
	}
	var narrow atomic.Int32
	tlsPeer.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := tlsPeer.TLS.Clone()
		chosen.GetConfigForClient = nil
		if slices.Contains(hello.SupportedCurves, tls.CurveP256) {
			chosen.CurvePreferences = []tls.CurveID{tls.CurveP256}
			return chosen, nil
		}
		if !slices.Equal(hello.SupportedCurves, []tls.CurveID{tls.X25519}) {
			return nil, errors.New("unexpected fixture curve offer")
		}
		if narrow.Add(1) == 1 {
			return nil, errors.New("fixture temporarily unavailable TLS config")
		}
		chosen.CurvePreferences = []tls.CurveID{tls.X25519}
		return chosen, nil
	}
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
	sshAddr := netip.MustParseAddrPort(listener.Addr().String())
	signer := newHandshakeSigner(t)
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	var opens atomic.Int32
	exited := serveRealitySSHFixture(listener, cfg, func(next gossh.NewChannel, packet realityChannelPacket) {
		if packet.Host != selected.String() || packet.Port != 443 {
			_ = next.Reject(gossh.Prohibited, "unexpected fixture destination")
			return
		}
		opens.Add(1)
		relayRealityFixtureChannel(next, tlsPeer.Listener.Addr().String())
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

	scan := func() *scanner.ScanReport {
		t.Helper()
		report, err := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
			Inventory: inventory, RootCAs: roots, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: 2 * time.Second,
			LookupIP: func(_ context.Context, network, name string) ([]netip.Addr, error) {
				if network != "ip" || name != approved+"." {
					t.Errorf("unexpected lookup %q %q", network, name)
				}
				return []netip.Addr{selected}, nil
			},
		})
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("measureRealityScan report=%+v err=%v", report, err)
		}
		return report
	}

	first := scan()
	row := first.Results[0]
	if narrow.Load() != 1 || opens.Load() != 2 || first.Outcome != scanner.OutcomeFailed || row.Status != "tls_failed" ||
		row.Curve != "CurveP256" || row.X25519 || row.CurveIncompatible || !row.CurveInconclusive || !row.NegotiationMeasured || row.SampleCount != 2 {
		t.Fatalf("transient peer alert report = outcome=%s row=%+v narrow=%d opens=%d", first.Outcome, row, narrow.Load(), opens.Load())
	}
	if !strings.Contains(row.Reason, "X25519 retry inconclusive") || strings.Contains(row.Reason, "without X25519 support") {
		t.Fatalf("row reason = %q, want inconclusive retry reason without a curve-support claim", row.Reason)
	}
}
