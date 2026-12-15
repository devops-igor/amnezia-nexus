package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// startMixedCurveServer prefers P-256 on the broad offer so the prober takes
// its X25519-only retry. When supportsX25519 is false the retry is rejected by
// the peer; otherwise the retry negotiates X25519.
func startMixedCurveServer(t *testing.T, supportsX25519 bool) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	certificate, roots := generateTestCertificate(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	peer.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := peer.TLS.Clone()
		chosen.GetConfigForClient = nil
		chosen.CurvePreferences = []tls.CurveID{tls.CurveP256}
		if supportsX25519 && !slices.Contains(hello.SupportedCurves, tls.CurveP256) {
			chosen.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		return chosen, nil
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, roots
}

func TestScanSNICurveRetryVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name           string
		supportsX25519 bool
		timeoutRetry   bool
		wantOutcome    Outcome
		wantStatus     string
		wantX25519     bool
		wantCurve      string
		wantReason     []string
		rejectReason   string
		incompatible   bool
		inconclusive   bool
	}{
		{
			name:           "definite rejection",
			supportsX25519: false,
			wantOutcome:    OutcomeNoCompatibleTarget,
			wantStatus:     "tls_failed",
			wantX25519:     false,
			wantCurve:      "CurveP256",
			wantReason:     []string{"NIST CurveP256 without X25519 support"},
			incompatible:   true,
		},
		{
			name:           "completed X25519 retry",
			supportsX25519: true,
			wantOutcome:    OutcomeMeasured,
			wantStatus:     "ok",
			wantX25519:     true,
			wantCurve:      "X25519",
		},
		{
			name:           "inconclusive retry timeout",
			supportsX25519: true,
			timeoutRetry:   true,
			wantOutcome:    OutcomeFailed,
			wantStatus:     "tls_failed",
			wantX25519:     false,
			wantCurve:      "CurveP256",
			wantReason:     []string{"NIST CurveP256", "X25519 retry inconclusive", "tcp dial timed out"},
			rejectReason:   "without X25519 support",
			inconclusive:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, roots := startMixedCurveServer(t, tc.supportsX25519)
			dials := 0
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
				Concurrency: 1, Timeout: 2 * time.Second,
				Inventory: testInventory(t, scanFixtureDomain),
				LookupIP:  scanFixtureLookup, GeoDB: scanFixtureGeoDB(), RootCAs: roots,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					dials++
					if tc.timeoutRetry && dials == 2 {
						return nil, context.DeadlineExceeded
					}
					return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
				},
			})
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("invalid controlled report: %+v %v", report, err)
			}
			row := report.Results[0]
			if dials != 2 || !row.NegotiationMeasured || !row.TLS13 || row.SampleCount != 2 || row.X25519 != tc.wantX25519 || row.Curve != tc.wantCurve {
				t.Fatalf("dial attempts=%d row=%+v, want two attempts and observed negotiation", dials, row)
			}
			if row.CurveIncompatible != tc.incompatible || row.CurveInconclusive != tc.inconclusive {
				t.Fatalf("verdict flags incompatible=%t inconclusive=%t, want %t/%t", row.CurveIncompatible, row.CurveInconclusive, tc.incompatible, tc.inconclusive)
			}
			fields := rawFirstResult(t, report)
			if _, present := fields["curve_incompatible"]; present != tc.incompatible {
				t.Fatalf("wire curve_incompatible present=%t, want %t", present, tc.incompatible)
			}
			if _, present := fields["curve_inconclusive"]; present != tc.inconclusive {
				t.Fatalf("wire curve_inconclusive present=%t, want %t", present, tc.inconclusive)
			}
			if row.RTTMS == nil {
				t.Fatal("a completed first handshake must carry the observed duration")
			}
			if report.Outcome != tc.wantOutcome || row.Status != tc.wantStatus {
				t.Fatalf("outcome=%s status=%s, want %s/%s (reason=%q)", report.Outcome, row.Status, tc.wantOutcome, tc.wantStatus, row.Reason)
			}
			for _, want := range tc.wantReason {
				if !strings.Contains(row.Reason, want) {
					t.Fatalf("reason = %q, want %q", row.Reason, want)
				}
			}
			if tc.rejectReason != "" && strings.Contains(row.Reason, tc.rejectReason) {
				t.Fatalf("inconclusive retry reason = %q must not claim %q", row.Reason, tc.rejectReason)
			}
		})
	}
}

func TestScanSNICurveRetryHandshakeTimeoutIsInconclusive(t *testing.T) {
	peer, roots := startMixedCurveServer(t, true)
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	accepted := make(chan struct{})
	go func() {
		conn, err := silent.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		close(accepted)
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
	}()
	dials := 0
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency: 1, Timeout: 300 * time.Millisecond,
		Inventory: testInventory(t, scanFixtureDomain),
		LookupIP:  scanFixtureLookup, GeoDB: scanFixtureGeoDB(), RootCAs: roots,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials++
			if dials == 2 {
				return (&net.Dialer{}).DialContext(ctx, network, silent.Addr().String())
			}
			return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
		},
	})
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("second dial never reached the silent listener")
	}
	if err != nil || report == nil || len(report.Results) != 1 || dials != 2 {
		t.Fatalf("handshake-timeout report=%+v dials=%d err=%v", report, dials, err)
	}
	row := report.Results[0]
	if report.Outcome != OutcomeFailed || row.Status != "tls_failed" || !row.NegotiationMeasured || row.X25519 || !row.CurveInconclusive || row.CurveIncompatible {
		t.Fatalf("handshake-timeout verdict = outcome=%s row=%+v", report.Outcome, row)
	}
	if !strings.Contains(row.Reason, "X25519 retry inconclusive") || strings.Contains(row.Reason, "without X25519 support") {
		t.Fatalf("handshake-timeout reason = %q, want inconclusive retry reason", row.Reason)
	}
}

func TestScanOutcomeSeparatesInconclusiveCurveFromConclusiveRejection(t *testing.T) {
	ok := ScanResult{Domain: "ok.example.test", Status: "ok", NegotiationMeasured: true, TLS13: true, X25519: true, ALPNH2: true}
	incompatible := ScanResult{Domain: "p256.example.test", Status: "tls_failed", NegotiationMeasured: true, CurveIncompatible: true}
	inconclusive := ScanResult{Domain: "unknown.example.test", Status: "tls_failed", NegotiationMeasured: true, CurveInconclusive: true}
	rejected := ScanResult{Domain: "rejected.example.test", Status: "rejected_destination"}
	for _, tc := range []struct {
		name    string
		results []ScanResult
		want    Outcome
	}{
		{"inconclusive only", []ScanResult{inconclusive}, OutcomeFailed},
		{"conclusive rejection only", []ScanResult{incompatible}, OutcomeNoCompatibleTarget},
		{"healthy only", []ScanResult{ok}, OutcomeMeasured},
		{"healthy plus inconclusive", []ScanResult{ok, inconclusive}, OutcomePartial},
		{"conclusive rejection plus inconclusive", []ScanResult{incompatible, inconclusive}, OutcomePartial},
		{"destination rejection plus inconclusive", []ScanResult{rejected, inconclusive}, OutcomePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanOutcome(tc.results); got != tc.want {
				t.Fatalf("scanOutcome = %s, want %s", got, tc.want)
			}
		})
	}
}
