package scanner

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
)

type mixedCurvePeer struct {
	supportsX25519 bool
	wrongALPN      bool
}

// startMixedCurveServer prefers P-256 on the broad offer so the prober takes
// its X25519-only retry. When supportsX25519 is false the peer answers that
// retry with its generic handshake_failure alert; otherwise the retry
// negotiates X25519, optionally with only http/1.1 available for ALPN.
func startMixedCurveServer(t *testing.T, cfg mixedCurvePeer) (*httptest.Server, *x509.CertPool) {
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
		if cfg.supportsX25519 && !slices.Contains(hello.SupportedCurves, tls.CurveP256) {
			chosen.CurvePreferences = []tls.CurveID{tls.X25519}
			if cfg.wrongALPN {
				chosen.NextProtos = []string{"http/1.1"}
			}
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
		wrongALPN      bool
		timeoutRetry   bool
		wantOutcome    Outcome
		wantStatus     string
		wantX25519     bool
		wantCurve      string
		wantALPN       string
		wantReason     []string
		rejectReason   string
		incompatible   bool
		inconclusive   bool
	}{
		{
			// The peer's X25519-only rejection is a generic handshake_failure
			// alert: it does not attribute the failure to curve support, so
			// the scan keeps the first observation and reports failed.
			name:           "generic peer rejection is inconclusive",
			supportsX25519: false,
			wantOutcome:    OutcomeFailed,
			wantStatus:     "tls_failed",
			wantX25519:     false,
			wantCurve:      "CurveP256",
			wantALPN:       "h2",
			wantReason:     []string{"NIST CurveP256", "X25519 retry inconclusive", "tls handshake failed"},
			rejectReason:   "without X25519 support",
			inconclusive:   true,
		},
		{
			name:           "completed X25519 retry",
			supportsX25519: true,
			wantOutcome:    OutcomeMeasured,
			wantStatus:     "ok",
			wantX25519:     true,
			wantCurve:      "X25519",
			wantALPN:       "h2",
		},
		{
			name:           "inconclusive retry timeout",
			supportsX25519: true,
			timeoutRetry:   true,
			wantOutcome:    OutcomeFailed,
			wantStatus:     "tls_failed",
			wantX25519:     false,
			wantCurve:      "CurveP256",
			wantALPN:       "h2",
			wantReason:     []string{"NIST CurveP256", "X25519 retry inconclusive", "tcp dial timed out"},
			rejectReason:   "without X25519 support",
			inconclusive:   true,
		},
		{
			// A completed X25519 retry rejected only for ALPN is a measured
			// ALPN rejection, never a curve rejection.
			name:           "completed X25519 with wrong ALPN",
			supportsX25519: true,
			wrongALPN:      true,
			wantOutcome:    OutcomeNoCompatibleTarget,
			wantStatus:     "tls_failed",
			wantX25519:     true,
			wantCurve:      "X25519",
			wantALPN:       "http/1.1",
			wantReason:     []string{"negotiated ALPN \"http/1.1\" instead of h2"},
			rejectReason:   "without X25519 support",
			inconclusive:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, roots := startMixedCurveServer(t, mixedCurvePeer{supportsX25519: tc.supportsX25519, wrongALPN: tc.wrongALPN})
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
			if dials != 2 || !row.NegotiationMeasured || !row.TLS13 || row.SampleCount != 2 || row.X25519 != tc.wantX25519 || row.Curve != tc.wantCurve || row.ALPN != tc.wantALPN {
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

// A same-peer transient TLS configuration failure answers the X25519-only
// retry with the generic internal_error alert. That alert does not attribute
// the failure to curve support, so the scan must stay inconclusive and the
// same peer's next scan must still complete X25519/h2.
func TestScanSNICurveRetryTransientPeerAlertStaysInconclusive(t *testing.T) {
	certificate, roots := generateTestCertificate(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	base := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	var narrow atomic.Int32
	peer.TLS = base.Clone()
	peer.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := base.Clone()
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
	peer.StartTLS()
	t.Cleanup(peer.Close)

	scan := func() (*ScanReport, int) {
		t.Helper()
		dials := 0
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1, Timeout: 2 * time.Second,
			Inventory: testInventory(t, scanFixtureDomain),
			LookupIP:  scanFixtureLookup, GeoDB: scanFixtureGeoDB(), RootCAs: roots,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials++
				return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
			},
		})
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("controlled report=%+v err=%v", report, err)
		}
		return report, dials
	}

	firstReport, firstDials := scan()
	first := firstReport.Results[0]
	if narrow.Load() != 1 || firstDials != 2 || !first.NegotiationMeasured || first.SampleCount != 2 || first.Curve != "CurveP256" || first.X25519 {
		t.Fatalf("transient alert arm did not observe two real handshakes: narrow=%d dials=%d row=%+v", narrow.Load(), firstDials, first)
	}
	if firstReport.Outcome != OutcomeFailed || first.Status != "tls_failed" || first.CurveIncompatible || !first.CurveInconclusive {
		t.Fatalf("a generic peer alert must not become a definitive curve rejection: outcome=%s row=%+v", firstReport.Outcome, first)
	}
	if !strings.Contains(first.Reason, "X25519 retry inconclusive") || strings.Contains(first.Reason, "without X25519 support") {
		t.Fatalf("reason = %q, want inconclusive retry reason without a curve-support claim", first.Reason)
	}

	controlReport, controlDials := scan()
	control := controlReport.Results[0]
	if narrow.Load() != 2 || controlDials != 2 || controlReport.Outcome != OutcomeMeasured || control.Status != "ok" || !control.X25519 || control.ALPN != "h2" || control.CurveIncompatible || control.CurveInconclusive {
		t.Fatalf("same-peer recovery control failed: narrow=%d dials=%d outcome=%s row=%+v", narrow.Load(), controlDials, controlReport.Outcome, control)
	}
}

func TestScanSNICurveRetryHandshakeTimeoutIsInconclusive(t *testing.T) {
	peer, roots := startMixedCurveServer(t, mixedCurvePeer{supportsX25519: true})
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
