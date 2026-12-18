package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// profileALPNPolicyPeer makes a loopback TLS peer answer "http/1.1" only
// to a ClientHello that offers the hybrid group, while classical offers get
// the ordinary "h2". It exercises a TLS terminator that chooses policy by
// ClientHello rather than one fixed profile per endpoint.
func profileALPNPolicyPeer(config *tls.Config) {
	base := config.Clone()
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		selected := base.Clone()
		selected.GetConfigForClient = nil
		selected.CurvePreferences = []tls.CurveID{tls.X25519}
		for _, curve := range hello.SupportedCurves {
			if curve == tls.X25519MLKEM768 {
				selected.NextProtos = []string{"http/1.1"}
			}
		}
		return selected, nil
	}
}

// TestProfileHelloALPNSelectsModernDecidingHandshake proves the modern_pq
// verdict is decided by the profile-shaped hybrid-offer handshake, not by the
// earlier classical gate: a peer that serves h2 to classical and http/1.1 to
// the hybrid offer is incompatible for modern_pq in both probe origins, while
// the legacy profile stays compatible.
func TestProfileHelloALPNSelectsModernDecidingHandshake(t *testing.T) {
	t.Run("tunneled", func(t *testing.T) {
		peer, roots := tunneledPeer(t, profileALPNPolicyPeer)
		legacy := scanTunneledProbe(t, peer, roots, EngineProfileLegacy)
		if legacy.Compatibility != CompatibilityCompatible {
			t.Fatalf("legacy control: %s", legacy.Compatibility)
		}
		modern := scanTunneledProbe(t, peer, roots, EngineProfileModernPQ)
		if modern.Compatibility != CompatibilityProtocolIncompatible || modern.ALPN != "http/1.1" || !modern.Compatibility.Rejected() {
			t.Errorf("modern hybrid-offer peer selected http/1.1; reported status=%s class=%s ALPN=%q attempts=%d",
				modern.Status, modern.Compatibility, modern.ALPN, modern.SampleCount)
		}
	})
	t.Run("deployment_helper", func(t *testing.T) {
		peer, ca := startScriptPeer(t, scanFixtureDomain, profileALPNPolicyPeer)
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			deployment := &scriptDeployment{
				addresses: []netip.Addr{scanFixtureAddress},
				probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), scanFixtureDomain, ca),
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.EngineProfile = profile
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%v err=%v", report, err)
			}
			row := report.Results[0]
			if profile == EngineProfileLegacy && row.Compatibility != CompatibilityCompatible {
				t.Fatalf("legacy control: %s", row.Compatibility)
			}
			if profile == EngineProfileModernPQ && (row.Compatibility != CompatibilityProtocolIncompatible || row.ALPN != "http/1.1") {
				t.Errorf("modern hybrid-offer peer selected http/1.1; reported status=%s class=%s ALPN=%q attempts=%d",
					row.Status, row.Compatibility, row.ALPN, row.SampleCount)
			}
		}
	})
}

// helloOffersHybridGroup reports whether a ClientHello carries the modern_pq
// hybrid key-exchange group.
func helloOffersHybridGroup(hello *tls.ClientHelloInfo) bool {
	for _, curve := range hello.SupportedCurves {
		if curve == tls.X25519MLKEM768 {
			return true
		}
	}
	return false
}

// alpnByOfferedGroup answers a fixed ALPN per ClientHello group offer: a
// classical-only offer gets classicalALPN and an offer carrying the hybrid
// group gets hybridALPN.
func alpnByOfferedGroup(config *tls.Config, classicalALPN, hybridALPN string) {
	base := config.Clone()
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		selected := base.Clone()
		selected.GetConfigForClient = nil
		selected.CurvePreferences = []tls.CurveID{tls.X25519}
		selected.NextProtos = []string{classicalALPN}
		if helloOffersHybridGroup(hello) {
			selected.NextProtos = []string{hybridALPN}
		}
		return selected, nil
	}
}

// scanScriptDeploymentProfile runs the shipped deployment helper through the
// scanner against a fresh loopback peer configured by configure.
func scanScriptDeploymentProfile(t *testing.T, profile string, configure func(*tls.Config)) ScanResult {
	t.Helper()
	peer, ca := startScriptPeer(t, scanFixtureDomain, configure)
	deployment := &scriptDeployment{
		addresses: []netip.Addr{scanFixtureAddress},
		probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), scanFixtureDomain, ca),
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.EngineProfile = profile
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%v err=%v", report, err)
	}
	return report.Results[0]
}

// TestProfileHelloClassicalALPNDoesNotSettleModern covers the inverse ALPN
// polarity of TestProfileHelloALPNSelectsModernDecidingHandshake: a peer that
// answers http/1.1 to the classical X25519 offer but h2 to the hybrid offer is
// still modern_pq-compatible in both probe origins, while the legacy profile
// rejects on the classical ALPN.
func TestProfileHelloClassicalALPNDoesNotSettleModern(t *testing.T) {
	configure := func(config *tls.Config) { alpnByOfferedGroup(config, "http/1.1", "h2") }
	t.Run("tunneled", func(t *testing.T) {
		peer, roots := tunneledPeer(t, configure)
		legacy := scanTunneledProbe(t, peer, roots, EngineProfileLegacy)
		if legacy.Compatibility != CompatibilityProtocolIncompatible || legacy.ALPN != "http/1.1" {
			t.Fatalf("legacy control = %s/%s ALPN=%q, want the classical ALPN rejection", legacy.Status, legacy.Compatibility, legacy.ALPN)
		}
		modern := scanTunneledProbe(t, peer, roots, EngineProfileModernPQ)
		if modern.Compatibility != CompatibilityCompatible || modern.ALPN != "h2" || modern.SampleCount != 2 {
			t.Fatalf("modern = %s/%s ALPN=%q attempts=%d, want compatible after the hybrid-offer h2 decision even though the classical offer got http/1.1",
				modern.Status, modern.Compatibility, modern.ALPN, modern.SampleCount)
		}
	})
	t.Run("deployment_helper", func(t *testing.T) {
		legacy := scanScriptDeploymentProfile(t, EngineProfileLegacy, configure)
		if legacy.Compatibility != CompatibilityProtocolIncompatible || legacy.ALPN != "http/1.1" {
			t.Fatalf("legacy control = %s/%s ALPN=%q, want the classical ALPN rejection", legacy.Status, legacy.Compatibility, legacy.ALPN)
		}
		modern := scanScriptDeploymentProfile(t, EngineProfileModernPQ, configure)
		if modern.Compatibility != CompatibilityCompatible || modern.ALPN != "h2" || modern.SampleCount != 2 {
			t.Fatalf("modern native = %s/%s ALPN=%q attempts=%d, want compatible from the hybrid-offer h2 decision",
				modern.Status, modern.Compatibility, modern.ALPN, modern.SampleCount)
		}
	})
}

// TestOpenSSLGroupPolicyWithoutHybridIsUnknownCapability proves the helper
// requires the hybrid group in the effective context's ClientHello, not only a
// new OpenSSL version: under a supported system_default group policy that
// omits the hybrid group the peer sees no hybrid offer and modern_pq reports
// unknown capability, while the default policy and legacy stay positive.
func TestOpenSSLGroupPolicyWithoutHybridIsUnknownCapability(t *testing.T) {
	var hybridOffers atomic.Int32
	configure := func(config *tls.Config) {
		alpnByOfferedGroup(config, "h2", "http/1.1")
		selectALPN := config.GetConfigForClient
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if helloOffersHybridGroup(hello) {
				hybridOffers.Add(1)
			}
			return selectALPN(hello)
		}
	}
	t.Run("default_policy", func(t *testing.T) {
		before := hybridOffers.Load()
		modern := scanScriptDeploymentProfile(t, EngineProfileModernPQ, configure)
		if hybridOffers.Load() == before {
			t.Fatal("fixture: the default policy sent no hybrid-offering ClientHello")
		}
		if modern.Compatibility != CompatibilityProtocolIncompatible || modern.ALPN != "http/1.1" || modern.SampleCount != 2 {
			t.Fatalf("default modern control = %s/%s ALPN=%q attempts=%d, want the hybrid-offer http/1.1 rejection",
				modern.Status, modern.Compatibility, modern.ALPN, modern.SampleCount)
		}
	})
	t.Run("system_default_groups_without_hybrid", func(t *testing.T) {
		const policy = "openssl_conf = fixture_init\n[fixture_init]\nssl_conf = fixture_ssl\n[fixture_ssl]\nsystem_default = fixture_defaults\n[fixture_defaults]\nGroups = X25519:prime256v1\n"
		path := filepath.Join(t.TempDir(), "openssl.cnf")
		if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OPENSSL_CONF", path)
		legacy := scanScriptDeploymentProfile(t, EngineProfileLegacy, configure)
		if legacy.Compatibility != CompatibilityCompatible || legacy.ALPN != "h2" {
			t.Fatalf("configured legacy control = %s/%s ALPN=%q, want the compatible classical gate", legacy.Status, legacy.Compatibility, legacy.ALPN)
		}
		before := hybridOffers.Load()
		modern := scanScriptDeploymentProfile(t, EngineProfileModernPQ, configure)
		if hybridOffers.Load() != before {
			t.Fatal("fixture misconfigured: the peer saw a hybrid offer despite the group policy")
		}
		if modern.Compatibility != CompatibilityUnknownCapability || modern.NegotiationMeasured || modern.Compatibility.Rejected() {
			t.Fatalf("configured modern = %s/%s ALPN=%q attempts=%d negotiated=%t, want unknown capability without a negotiation",
				modern.Status, modern.Compatibility, modern.ALPN, modern.SampleCount, modern.NegotiationMeasured)
		}
	})
}

// TestHybridHelloTimeoutIsIncompleteEvidence keeps a connected silent peer on
// the deciding hybrid-offer attempt as transport evidence: the deadline is
// classified from the probe context and never becomes a protocol rejection.
func TestHybridHelloTimeoutIsIncompleteEvidence(t *testing.T) {
	peer, pool := tunneledPeer(t, nil)
	var attempts int
	var silent net.Conn
	t.Cleanup(func() {
		if silent != nil {
			_ = silent.Close()
		}
	})
	result := ProbeTLSH2(t.Context(), scanFixtureDomain, ProbeOptions{
		Timeout:       600 * time.Millisecond,
		RootCAs:       pool,
		EngineProfile: EngineProfileModernPQ,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			attempts++
			if attempts == 1 {
				return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
			}
			local, remote := net.Pipe()
			silent = remote
			return local, nil
		},
	})
	if attempts != 2 {
		t.Fatalf("setup: want completed classical dial then silent connected hybrid attempt, got %d dials", attempts)
	}
	class := deriveCompatibility(EngineProfileModernPQ, "tls_failed", []AddressMeasurement{probeMeasurement(scanFixtureDomain, result)})
	if class.Rejected() || result.Failure != "tls_timeout" {
		t.Errorf("silent connected hybrid attempt: failure=%q class=%q measured=%t, want non-rejection tls_timeout",
			result.Failure, class, result.Negotiated)
	}
}

// TestHybridOfferHostCapabilityNegative proves a host TLS stack that cannot
// offer the hybrid group yields explicit unknown capability rather than a
// compatible result, for both probe origins, while the legacy profile stays
// unaffected.
func TestHybridOfferHostCapabilityNegative(t *testing.T) {
	t.Run("tunneled", func(t *testing.T) {
		peer, pool := tunneledPeer(t, nil)
		previous := hostHybridOfferSupported
		hostHybridOfferSupported = func() bool { return false }
		defer func() { hostHybridOfferSupported = previous }()

		legacy := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible {
			t.Fatalf("legacy control = %+v, want compatible", legacy)
		}
		modern := scanTunneledProbe(t, peer, pool, EngineProfileModernPQ)
		if modern.Status != "tls_failed" || modern.Compatibility != CompatibilityUnknownCapability ||
			modern.Compatibility.Rejected() || modern.Compatibility == CompatibilityCompatible {
			t.Fatalf("modern_pq without a hybrid offer = %+v, want explicit unknown capability", modern)
		}
		if !strings.Contains(modern.Reason, "cannot offer the hybrid") {
			t.Fatalf("reason = %q, want the missing hybrid offer named", modern.Reason)
		}
	})

	t.Run("deployment_helper", func(t *testing.T) {
		peer, ca := startScriptPeer(t, scanFixtureDomain, nil)
		host, port, err := net.SplitHostPort(peer.Listener.Addr().String())
		if err != nil {
			t.Fatalf("split listener address: %v", err)
		}
		listenAddress := netip.MustParseAddr(host)
		// Simulate an older host TLS stack whose default groups carry no
		// ML-KEM hybrid group.
		const olderStack = "import ssl as _ssl\n_ssl.OPENSSL_VERSION_INFO = (3, 4, 0, 0, 0)\n"
		run := func(profile string) AddressMeasurement {
			t.Helper()
			raw, code := runDeploymentScriptSource(t, olderStack+deploymentProbeSource,
				[]string{"measure", scanFixtureDomain, listenAddress.String(), port, profile, "2000"},
				[]string{"SSL_CERT_FILE=" + ca}, "")
			if code != 0 {
				t.Fatalf("helper %s exit=%d stdout=%q", profile, code, raw)
			}
			measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), listenAddress)
			if err != nil {
				t.Fatalf("parse %s helper reply: %v (%s)", profile, err, raw)
			}
			return measurement
		}
		legacy := run(EngineProfileLegacy)
		if legacy.Status != "ok" || deriveCompatibility(EngineProfileLegacy, legacy.Status, []AddressMeasurement{legacy}) != CompatibilityCompatible {
			t.Fatalf("legacy control = %+v, want compatible", legacy)
		}
		modern := run(EngineProfileModernPQ)
		class := deriveCompatibility(EngineProfileModernPQ, modern.Status, []AddressMeasurement{modern})
		if modern.Status != "tls_failed" || modern.Failure != "tls_unavailable" ||
			class != CompatibilityUnknownCapability || class.Rejected() {
			t.Fatalf("modern_pq without a hybrid offer = %+v class=%q, want explicit unknown capability", modern, class)
		}
	})
}

// TestCertificateFailureOnDecidingHybridHelloIsClassified keeps a verifier
// rejection on the deciding hybrid-offer attempt as the verifier's own
// certificate failure instead of being swallowed into a protocol rejection.
func TestCertificateFailureOnDecidingHybridHelloIsClassified(t *testing.T) {
	correctCertificate, pool := generateTestCertificate(t, scanFixtureDomain)
	wrongCertificate, _ := generateTestCertificate(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	base := &tls.Config{
		Certificates: []tls.Certificate{correctCertificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := base.Clone()
		chosen.GetConfigForClient = nil
		for _, curve := range hello.SupportedCurves {
			if curve == tls.X25519MLKEM768 {
				chosen.Certificates = []tls.Certificate{wrongCertificate}
			}
		}
		return chosen, nil
	}
	peer.TLS = base
	peer.StartTLS()
	t.Cleanup(peer.Close)
	legacy := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
	if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible {
		t.Fatalf("legacy control = %+v, want compatible", legacy)
	}
	modern := scanTunneledProbe(t, peer, pool, EngineProfileModernPQ)
	if modern.Compatibility != CompatibilityCertificateFailure || modern.CertFailureKind != certFailureUntrusted ||
		modern.NegotiationMeasured || !modern.Compatibility.Rejected() {
		t.Fatalf("modern_pq row = %+v, want the verifier's untrusted certificate failure on the deciding attempt", modern)
	}
}

// TestChainBudgetEvaluatedOnEveryResolvedAddress keeps the chain budget gate
// on every resolved address and on the deciding handshake: an over-budget
// chain on the first or second address rejects the candidate, while a
// short-chain destination stays compatible.
func TestChainBudgetEvaluatedOnEveryResolvedAddress(t *testing.T) {
	small, pool := tunneledPeer(t, nil)
	largeCertificate, _, caPath, _ := largeChainCertificate(t, scanFixtureDomain)
	ca, err := os.ReadFile(caPath)
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatalf("fixture CA: %v", err)
	}
	large, _ := tunneledPeer(t, func(config *tls.Config) {
		config.Certificates = []tls.Certificate{largeCertificate}
	})
	const first = "11.0.0.1"
	const second = "11.0.0.2"
	for _, tc := range []struct {
		which          string
		overBudgetAddr string
		wantDials      int
	}{
		{which: "first", overBudgetAddr: first, wantDials: 2},
		{which: "second", overBudgetAddr: second, wantDials: 2},
		{which: "neither", wantDials: 2},
	} {
		t.Run(tc.which, func(t *testing.T) {
			dials := 0
			options := ScannerOptions{
				Concurrency: 1, Timeout: 3 * time.Second,
				Inventory: testInventory(t, scanFixtureDomain), GeoDB: scanFixtureGeoDB(),
				RootCAs: pool, EngineProfile: EngineProfileLegacy,
				ResolveDomain: func(context.Context, string) ([]net.IP, error) {
					return []net.IP{net.ParseIP(first), net.ParseIP(second)}, nil
				},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials++
					expected := small.Listener.Addr().String()
					switch addr {
					case first + ":443":
						if tc.overBudgetAddr == first {
							expected = large.Listener.Addr().String()
						}
					case second + ":443":
						if tc.overBudgetAddr == second {
							expected = large.Listener.Addr().String()
						}
					default:
						return nil, fmt.Errorf("unexpected destination %q", addr)
					}
					return (&net.Dialer{}).DialContext(ctx, network, expected)
				},
			}
			report, e := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if e != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%v err=%v", report, e)
			}
			row := report.Results[0]
			if dials != tc.wantDials {
				t.Fatalf("fixture dialled %d addresses, want %d", dials, tc.wantDials)
			}
			if tc.which == "neither" {
				if row.Status != "ok" || row.Compatibility != CompatibilityCompatible {
					t.Errorf("short-chain control: status=%s class=%s", row.Status, row.Compatibility)
				}
				return
			}
			if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
				!strings.Contains(row.Reason, "exceeds the 8192-byte") {
				t.Errorf("over-budget chain on %s address: status=%s class=%s reported bytes=%s dials=%d",
					tc.which, row.Status, row.Compatibility, derefInt(row.CertChainBytes), dials)
			}
		})
	}
}

// TestCertificateChainBytesPreservesOverLimitEvidence keeps a positively
// measured over-limit presented chain distinct from a missing measurement, on
// both readers, including a chain above the former 64 KiB drop bound.
func TestCertificateChainBytesPreservesOverLimitEvidence(t *testing.T) {
	if got := certificateChainBytes(nil); got != nil {
		t.Fatalf("no certificate presented = %v, want absent", *got)
	}
	short := certificateChainBytes([]*x509.Certificate{{Raw: make([]byte, 1200)}})
	if short == nil || *short != 1200 || exceedsProfileChainLimit(EngineProfileLegacy, short) {
		t.Fatalf("short chain = %v, want 1200 within the legacy budget", short)
	}
	over := certificateChainBytes([]*x509.Certificate{{Raw: make([]byte, 70000)}})
	if over == nil || *over != 70000 || !exceedsProfileChainLimit(EngineProfileLegacy, over) ||
		!exceedsProfileChainLimit(EngineProfileModernPQ, over) {
		t.Fatalf("over-limit chain = %v, want a positive 70000-byte over-budget measurement", over)
	}

	// The shipped helper reports the presented chain, keeping a large chain
	// positive instead of dropping it, and reports a host stack that cannot
	// measure the presented chain as inconclusive rather than ok/compatible.
	const hugePresentedChain = `import socket as _socket
import ssl as _ssl
import time as _time
if not hasattr(_ssl.SSLSocket, "get_unverified_chain"):
    _ssl.SSLSocket.get_unverified_chain = lambda self: []
_clock_now = [0.0]
_time.monotonic = lambda: _clock_now[0]
class _FakeSock:
    def __init__(self, family, *args, **kwargs):
        pass
    def settimeout(self, value):
        pass
    def connect(self, address):
        _clock_now[0] += 0.01
    def close(self):
        pass
class _FakeTLSSock:
    def version(self):
        return "TLSv1.3"
    def selected_alpn_protocol(self):
        return "h2"
    def getpeercert(self):
        return {"subject": "fixture"}
    def get_unverified_chain(self):
        return [b"x" * 70000]
    def get_verified_chain(self):
        return [b"y" * 1000]
    def close(self):
        pass
class _FakeContext:
    minimum_version = None
    def set_alpn_protocols(self, protocols):
        pass
    def set_ecdh_curve(self, curve):
        pass
    def wrap_socket(self, sock, server_hostname=None):
        return _FakeTLSSock()
_socket.socket = _FakeSock
_ssl.create_default_context = lambda: _FakeContext()
`
	raw, code := runDeploymentScriptSource(t, hugePresentedChain+deploymentProbeSource,
		[]string{"measure", scanFixtureDomain, scanFixtureAddress.String(), "443", EngineProfileLegacy, "2000"}, nil, "")
	if code != 0 {
		t.Fatalf("helper exit=%d stdout=%q", code, raw)
	}
	measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), scanFixtureAddress)
	if err != nil {
		t.Fatalf("parse helper reply: %v (%s)", err, raw)
	}
	if measurement.CertChainBytes == nil || *measurement.CertChainBytes != 70000 {
		t.Fatalf("helper measurement = %+v, want the positive 70000-byte presented chain", measurement)
	}
	class := deriveCompatibility(EngineProfileLegacy, measurement.Status, []AddressMeasurement{measurement})
	if class != CompatibilityProtocolIncompatible {
		t.Fatalf("helper class = %q, want the over-budget chain rejected", class)
	}

	const noPresentedChain = `import shutil as _shutil
_shutil.which = lambda name: None
import socket as _socket
import ssl as _ssl
import time as _time
_clock_now = [0.0]
_time.monotonic = lambda: _clock_now[0]
class _FakeSock:
    def __init__(self, family, *args, **kwargs):
        pass
    def settimeout(self, value):
        pass
    def connect(self, address):
        _clock_now[0] += 0.01
    def close(self):
        pass
class _FakeTLSSock:
    def version(self):
        return "TLSv1.3"
    def selected_alpn_protocol(self):
        return "h2"
    def getpeercert(self):
        return {"subject": "fixture"}
    def close(self):
        pass
class _FakeContext:
    minimum_version = None
    def set_alpn_protocols(self, protocols):
        pass
    def set_ecdh_curve(self, curve):
        pass
    def wrap_socket(self, sock, server_hostname=None):
        return _FakeTLSSock()
_socket.socket = _FakeSock
_ssl.create_default_context = lambda: _FakeContext()
`
	raw, code = runDeploymentScriptSource(t, noPresentedChain+deploymentProbeSource,
		[]string{"measure", scanFixtureDomain, scanFixtureAddress.String(), "443", EngineProfileLegacy, "2000"}, nil, "")
	if code != 0 {
		t.Fatalf("helper without presented chain exit=%d stdout=%q", code, raw)
	}
	measurement, err = parseMeasureReply([]byte(strings.TrimSpace(raw)), scanFixtureAddress)
	if err != nil {
		t.Fatalf("parse helper reply without presented chain: %v (%s)", err, raw)
	}
	if measurement.CertChainBytes != nil {
		t.Fatalf("helper measurement = %+v, want the chain budget unknown when the stack cannot report the presented chain", measurement)
	}
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" || !measurement.NegotiationMeasured {
		t.Fatalf("helper measurement = %+v, want an explicit inconclusive tls_unavailable with the completed negotiation recorded", measurement)
	}
	class = deriveCompatibility(EngineProfileLegacy, measurement.Status, []AddressMeasurement{measurement})
	if class != CompatibilityUnknownCapability || class.Rejected() || class == CompatibilityCompatible {
		t.Fatalf("missing chain measurement class = %q, want unknown capability (inconclusive, never compatible or rejected)", class)
	}
	if !strings.Contains(measurement.Reason, "certificate chain") {
		t.Fatalf("missing chain reason = %q, want the unmeasured certificate chain named", measurement.Reason)
	}
}

// TestHelperSecondDialRefusalIsRowLocalTransportFailure proves a refused retry
// dial in the shipped helper is a valid per-address transport observation: the
// helper exits 0 with a connect_failed reply and no fabricated duration, the
// real parser accepts it, and the scanner keeps the healthy sibling.
func TestHelperSecondDialRefusalIsRowLocalTransportFailure(t *testing.T) {
	const gateSucceeds = "\n_wrap_index[0] = 1\n"
	const secondDialRefusal = `
_saved_connect = _FakeSock.connect
def _probe_connect(self, address):
    if _connect_index[0] == 1:
        raise ConnectionRefusedError("scripted second connection refusal")
    return _saved_connect(self, address)
_FakeSock.connect = _probe_connect
`
	address := netip.MustParseAddr("11.0.0.1")
	run := func(t *testing.T, fault string) string {
		t.Helper()
		raw, code := runDeploymentScriptSource(t, retryTimingPrefix+gateSucceeds+fault+deploymentProbeSource,
			[]string{"measure", scanFixtureDomain, address.String(), "443", EngineProfileModernPQ, "2000"}, nil, "")
		if code != 0 {
			t.Fatalf("helper setup exited %d: %q", code, raw)
		}
		return strings.TrimSpace(raw)
	}
	baseline := run(t, "\n")
	pt, err := parseMeasureReply([]byte(baseline), address)
	if err != nil || pt.Status != "ok" || pt.Attempts != 2 {
		t.Fatalf("stable two-handshake control: %s error=%v", baseline, err)
	}
	failed := run(t, secondDialRefusal)
	refused, err := parseMeasureReply([]byte(failed), address)
	if err != nil {
		t.Fatalf("retry dial refusal reply was rejected by the parser: %v (%s)", err, failed)
	}
	if refused.Status != "connect_failed" || refused.Failure != "retry_connect_failed" ||
		refused.Attempts != 2 || refused.ConnectMS != nil || refused.TLSMS != nil ||
		refused.NegotiationMeasured || refused.CertChainBytes != nil {
		t.Fatalf("refused observation = %+v, want row-local transport failure with no fabricated timing", refused)
	}

	probe := NewSSHDeploymentProbe(func(_ context.Context, _ string, _ string) (string, string, int, error) {
		return failed, "", 0, nil
	})
	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{address}), nil
		},
		measure: func(ctx context.Context, domain string, ip netip.Addr, timeout time.Duration) (AddressMeasurement, error) {
			if domain != scanFixtureDomain {
				return parseMeasureReply([]byte(testMeasureReplyJSON(t, ip.String(), 2, 3)), ip)
			}
			return probe.Measure(ctx, domain, ip, timeout, EngineProfileModernPQ)
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain, "other.example.test")
	options.EngineProfile = EngineProfileModernPQ
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 2 {
		t.Fatalf("second dial refusal dropped the scan instead of one candidate: helper exit=0 raw=%s scan error=%v", failed, err)
	}
	row := scanResultForDomain(t, report, scanFixtureDomain)
	healthy := scanResultForDomain(t, report, "other.example.test")
	if row.Compatibility != CompatibilityTransportFailure || healthy.Compatibility != CompatibilityCompatible {
		t.Errorf("retry refused=%s sibling=%s; want transport failure plus compatible sibling", row.Compatibility, healthy.Compatibility)
	}
	if row.Compatibility.Rejected() || report.Outcome != OutcomePartial {
		t.Fatalf("refused row class=%q outcome=%s, want non-conclusive transport evidence in a partial report", row.Compatibility, report.Outcome)
	}
}
