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
		name              string
		peer              func(t *testing.T) (*httptest.Server, string)
		wantOutcome       Outcome
		wantStatus        string
		wantX25519        bool
		wantCurve         string
		wantALPN          string
		wantAttempts      int
		wantNegotiated    bool
		wantInconclusive  bool
		wantCurveIncompat bool
		wantCompatibility Compatibility
		wantReason        []string
		rejectReason      string
	}{
		{
			// A P-256-only peer rejects the X25519-only offer. The bounded
			// P-256 attribution handshake then proves which group the peer
			// accepts, which is a conclusive protocol incompatibility.
			name: "P-256-only peer is a conclusive rejection",
			peer: func(t *testing.T) (*httptest.Server, string) {
				return startMixedCurveServer(t, mixedCurvePeer{supportsX25519: false})
			},
			wantOutcome:       OutcomeNoCompatibleTarget,
			wantStatus:        "tls_failed",
			wantX25519:        false,
			wantCurve:         "P-256",
			wantALPN:          "h2",
			wantAttempts:      3,
			wantNegotiated:    true,
			wantInconclusive:  false,
			wantCurveIncompat: true,
			wantCompatibility: CompatibilityProtocolIncompatible,
			wantReason:        []string{"negotiated P-256 without X25519 support"},
		},
		{
			name: "completed X25519 handshake",
			peer: func(t *testing.T) (*httptest.Server, string) {
				return startMixedCurveServer(t, mixedCurvePeer{supportsX25519: true})
			},
			wantOutcome:       OutcomeMeasured,
			wantStatus:        "ok",
			wantX25519:        true,
			wantCurve:         "X25519",
			wantALPN:          "h2",
			wantAttempts:      1,
			wantNegotiated:    true,
			wantCompatibility: CompatibilityCompatible,
		},
		{
			name: "completed X25519 with wrong ALPN",
			peer: startWrongALPNPeer,
			// A completed handshake with only http/1.1 is a measured ALPN
			// rejection, never a curve rejection.
			wantOutcome:       OutcomeNoCompatibleTarget,
			wantStatus:        "tls_failed",
			wantX25519:        true,
			wantCurve:         "X25519",
			wantALPN:          "http/1.1",
			wantAttempts:      1,
			wantNegotiated:    true,
			wantInconclusive:  false,
			wantCompatibility: CompatibilityProtocolIncompatible,
			wantReason:        []string{`negotiated ALPN "http/1.1" instead of h2`},
			rejectReason:      "without X25519 support",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, caFile := tc.peer(t)
			deployment := &scriptDeployment{
				addresses: []netip.Addr{scanFixtureAddress},
				probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), scanFixtureDomain, caFile),
			}
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
				Concurrency: 1, Timeout: 4 * time.Second,
				Inventory:          testInventory(t, scanFixtureDomain),
				GeoDB:              scanFixtureGeoDB(),
				Deployment:         deployment,
				ObservationSamples: 1,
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
			if row.CurveIncompatible != tc.wantCurveIncompat || row.CurveInconclusive != tc.wantInconclusive {
				t.Fatalf("verdict flags incompatible=%t inconclusive=%t, want %t/%t",
					row.CurveIncompatible, row.CurveInconclusive, tc.wantCurveIncompat, tc.wantInconclusive)
			}
			if row.Compatibility != tc.wantCompatibility || row.EngineProfile != EngineProfileLegacy {
				t.Fatalf("compatibility = %q profile = %q, want %q/legacy", row.Compatibility, row.EngineProfile, tc.wantCompatibility)
			}
			fields := rawFirstResult(t, report)
			if _, present := fields["curve_incompatible"]; present != tc.wantCurveIncompat {
				t.Fatalf("wire curve_incompatible present=%t, want %t", present, tc.wantCurveIncompat)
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

// A same-peer transient TLS configuration failure across the first scan's
// attempts stays inconclusive: the peer refuses every hello the bounded
// attribution can make, so nothing attributes the alerts to a curve. The same
// peer's next scan still completes X25519/h2.
func TestScanSNICurveRetryTransientPeerAlertStaysInconclusive(t *testing.T) {
	certificate, _, caFile := generateTestCertificateCAFile(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	base := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	var calls atomic.Int32
	peer.TLS = base.Clone()
	peer.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		// The first scan probes X25519 at TLS 1.3, the default group list at
		// TLS 1.2 and P-256 at TLS 1.3; a transient fault covers all three so
		// no attribution can be derived from the alerts.
		if calls.Add(1) <= 3 {
			return nil, errFixtureTransientTLSConfig
		}
		if !slices.Equal(hello.SupportedCurves, []tls.CurveID{tls.X25519}) {
			return nil, errUnexpectedFixtureCurveOffer
		}
		chosen := base.Clone()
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
			Concurrency: 1, Timeout: 4 * time.Second,
			Inventory:          testInventory(t, scanFixtureDomain),
			GeoDB:              scanFixtureGeoDB(),
			Deployment:         deployment,
			ObservationSamples: 1,
		})
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("controlled report=%+v err=%v", report, err)
		}
		return report
	}

	firstReport := scan()
	first := firstReport.Results[0]
	if firstReport.Outcome != OutcomeFailed || first.Status != "tls_failed" || first.CurveIncompatible ||
		first.Compatibility != CompatibilityTransportFailure {
		t.Fatalf("a generic peer alert must not become a definitive curve rejection: outcome=%s row=%+v",
			firstReport.Outcome, first)
	}
	if first.NegotiationMeasured || first.SampleCount != 3 || !strings.Contains(first.Reason, "tls handshake failed") {
		t.Fatalf("unattributed first scan = %+v, want three failed attempts with no completed negotiation", first)
	}
	if strings.Contains(first.Reason, "without X25519 support") {
		t.Fatalf("reason = %q must not claim missing X25519 support", first.Reason)
	}

	controlReport := scan()
	control := controlReport.Results[0]
	if calls.Load() < 4 || controlReport.Outcome != OutcomeMeasured || control.Status != "ok" || !control.X25519 ||
		control.ALPN != "h2" || control.CurveIncompatible || control.CurveInconclusive {
		t.Fatalf("same-peer recovery control failed: calls=%d outcome=%s row=%+v", calls.Load(), controlReport.Outcome, control)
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
	ok := ScanResult{Domain: "ok.example.test", Status: "ok", Compatibility: CompatibilityCompatible, NegotiationMeasured: true, TLS13: true, X25519: true, ALPNH2: true}
	incompatible := ScanResult{Domain: "p256.example.test", Status: "tls_failed", Compatibility: CompatibilityProtocolIncompatible, NegotiationMeasured: true, CurveIncompatible: true}
	inconclusive := ScanResult{Domain: "unknown.example.test", Status: "tls_failed", Compatibility: CompatibilityUnknownCapability, NegotiationMeasured: true, CurveInconclusive: true}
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
