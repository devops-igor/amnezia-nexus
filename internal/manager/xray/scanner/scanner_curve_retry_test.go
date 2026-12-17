package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	errUnexpectedFixtureCurveOffer = errors.New("unexpected fixture curve offer")
	errFixtureTransientTLSConfig   = errors.New("fixture temporarily unavailable TLS config")
)

type mixedCurvePeer struct {
	supportsX25519 bool
	wrongALPN      bool
}

// startMixedCurveServer configures a real TLS 1.3 peer. The deployment helper
// offers X25519 first; when supportsX25519 is false the peer rejects that offer
// and the helper retries with the default group list. A transientAlert peer
// returns a TLS configuration error on the first X25519-only offer and succeeds
// afterwards, still speaking X25519.
func startMixedCurveServer(t *testing.T, cfg mixedCurvePeer) (*httptest.Server, string) {
	t.Helper()
	certificate, _, caFile := generateTestCertificateCAFile(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	base := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	if !cfg.supportsX25519 && !cfg.wrongALPN {
		base.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	peer.TLS = base
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, caFile
}

func startWrongALPNPeer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	return startScriptPeer(t, scanFixtureDomain, func(config *tls.Config) {
		config.NextProtos = []string{"http/1.1"}
	})
}

func TestScanSNICurveRetryVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name             string
		peer             func(t *testing.T) (*httptest.Server, string)
		wantOutcome      Outcome
		wantStatus       string
		wantX25519       bool
		wantCurve        string
		wantALPN         string
		wantAttempts     int
		wantNegotiated   bool
		wantInconclusive bool
		wantReason       []string
		rejectReason     string
	}{
		{
			// A P-256-only peer rejects the X25519-only offer with a generic
			// handshake alert. The helper retries with the default group list;
			// the generic alert does not attribute the failure to curve support,
			// so the candidate stays inconclusive.
			name: "generic peer rejection is inconclusive",
			peer: func(t *testing.T) (*httptest.Server, string) {
				return startMixedCurveServer(t, mixedCurvePeer{supportsX25519: false})
			},
			wantOutcome:      OutcomeFailed,
			wantStatus:       "tls_failed",
			wantX25519:       false,
			wantCurve:        "",
			wantALPN:         "h2",
			wantAttempts:     2,
			wantNegotiated:   true,
			wantInconclusive: true,
			wantReason:       []string{"X25519 retry inconclusive", "tls handshake failed"},
			rejectReason:     "without X25519 support",
		},
		{
			name: "completed X25519 handshake",
			peer: func(t *testing.T) (*httptest.Server, string) {
				return startMixedCurveServer(t, mixedCurvePeer{supportsX25519: true})
			},
			wantOutcome:    OutcomeMeasured,
			wantStatus:     "ok",
			wantX25519:     true,
			wantCurve:      "X25519",
			wantALPN:       "h2",
			wantAttempts:   1,
			wantNegotiated: true,
		},
		{
			name: "completed X25519 with wrong ALPN",
			peer: startWrongALPNPeer,
			// A completed handshake with only http/1.1 is a measured ALPN
			// rejection, never a curve rejection.
			wantOutcome:      OutcomeNoCompatibleTarget,
			wantStatus:       "tls_failed",
			wantX25519:       true,
			wantCurve:        "X25519",
			wantALPN:         "http/1.1",
			wantAttempts:     1,
			wantNegotiated:   true,
			wantInconclusive: false,
			wantReason:       []string{`negotiated ALPN "http/1.1" instead of h2`},
			rejectReason:     "without X25519 support",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, caFile := tc.peer(t)
			deployment := &scriptDeployment{
				addresses: []netip.Addr{scanFixtureAddress},
				probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), scanFixtureDomain, caFile),
			}
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
				Concurrency: 1, Timeout: 2 * time.Second,
				Inventory:  testInventory(t, scanFixtureDomain),
				GeoDB:      scanFixtureGeoDB(),
				Deployment: deployment,
			})
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("invalid controlled report: %+v %v", report, err)
			}
			row := report.Results[0]
			if row.SampleCount != tc.wantAttempts || row.NegotiationMeasured != tc.wantNegotiated || row.TLS13 != tc.wantNegotiated ||
				row.X25519 != tc.wantX25519 || row.Curve != tc.wantCurve || row.ALPN != tc.wantALPN {
				t.Fatalf("row=%+v, want attempts=%d negotiated=%v x25519=%v curve=%q alpn=%q",
					row, tc.wantAttempts, tc.wantNegotiated, tc.wantX25519, tc.wantCurve, tc.wantALPN)
			}
			if row.CurveIncompatible || row.CurveInconclusive != tc.wantInconclusive {
				t.Fatalf("verdict flags incompatible=%t inconclusive=%t, want false/%t", row.CurveIncompatible, row.CurveInconclusive, tc.wantInconclusive)
			}
			fields := rawFirstResult(t, report)
			if _, present := fields["curve_incompatible"]; present {
				t.Fatal("wire curve_incompatible must stay absent")
			}
			if _, present := fields["curve_inconclusive"]; present != tc.wantInconclusive {
				t.Fatalf("wire curve_inconclusive present=%t, want %t", present, tc.wantInconclusive)
			}
			if tc.wantNegotiated && row.RTTMS == nil {
				t.Fatal("a completed handshake must carry the observed native duration")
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
				t.Fatalf("reason = %q must not claim %q", row.Reason, tc.rejectReason)
			}
		})
	}
}

// A same-peer transient TLS configuration failure during the first X25519-only
// offer stays inconclusive; the same peer's next scan still completes X25519/h2.
func TestScanSNICurveRetryTransientPeerAlertStaysInconclusive(t *testing.T) {
	certificate, _, caFile := generateTestCertificateCAFile(t, scanFixtureDomain)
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
			return nil, errUnexpectedFixtureCurveOffer
		}
		if narrow.Add(1) == 1 {
			return nil, errFixtureTransientTLSConfig
		}
		chosen.CurvePreferences = []tls.CurveID{tls.X25519}
		return chosen, nil
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)

	deployment := &scriptDeployment{
		addresses: []netip.Addr{scanFixtureAddress},
		probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), scanFixtureDomain, caFile),
	}
	scan := func() *ScanReport {
		t.Helper()
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1, Timeout: 2 * time.Second,
			Inventory:  testInventory(t, scanFixtureDomain),
			GeoDB:      scanFixtureGeoDB(),
			Deployment: deployment,
		})
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("controlled report=%+v err=%v", report, err)
		}
		return report
	}

	firstReport := scan()
	first := firstReport.Results[0]
	if firstReport.Outcome != OutcomeFailed || first.Status != "tls_failed" || first.CurveIncompatible {
		t.Fatalf("a generic peer alert must not become a definitive curve rejection: outcome=%s row=%+v", firstReport.Outcome, first)
	}
	if !strings.Contains(first.Reason, "X25519 retry inconclusive") && !strings.Contains(first.Reason, "tls handshake failed") {
		t.Fatalf("reason = %q, want an inconclusive failure reason", first.Reason)
	}
	if strings.Contains(first.Reason, "without X25519 support") {
		t.Fatalf("reason = %q must not claim missing X25519 support", first.Reason)
	}

	controlReport := scan()
	control := controlReport.Results[0]
	if narrow.Load() < 2 || controlReport.Outcome != OutcomeMeasured || control.Status != "ok" || !control.X25519 ||
		control.ALPN != "h2" || control.CurveIncompatible || control.CurveInconclusive {
		t.Fatalf("same-peer recovery control failed: narrow=%d outcome=%s row=%+v", narrow.Load(), controlReport.Outcome, control)
	}
}

func TestScanSNICurveRetryHandshakeTimeoutIsInconclusive(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentTLSFailed(address, "tls handshake timed out", 1, false, false, false), nil
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("handshake-timeout report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if report.Outcome != OutcomeFailed || row.Status != "tls_failed" || row.NegotiationMeasured || row.X25519 || !strings.Contains(row.Reason, "timed out") {
		t.Fatalf("handshake-timeout verdict = outcome=%s row=%+v", report.Outcome, row)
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
