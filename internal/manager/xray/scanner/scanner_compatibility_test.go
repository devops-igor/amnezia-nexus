package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// writeTestCAFile writes one CA certificate as PEM for the deployment helper's
// standard trust-store override.
func writeTestCAFile(t *testing.T, caDER []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}
	return path
}

// TestDeriveCompatibilityVocabulary pins the single compatibility vocabulary:
// each validated observation maps to exactly one class, an unknown capability
// is never a rejection, and the profile's handshake budget decides a chain
// that negotiated correctly but is too large to mirror.
func TestDeriveCompatibilityVocabulary(t *testing.T) {
	limit := legacyMaxChainBytes + 1
	underLimit := legacyMaxChainBytes
	modern := modernPQMaxChainBytes + 1

	ok := func(chain *int) AddressMeasurement {
		measurement := deploymentOK(scanFixtureAddress, 2, 3)
		measurement.CertChainBytes = chain
		return measurement
	}
	unobservedGroup := func(chain *int) AddressMeasurement {
		measurement := deploymentOK(scanFixtureAddress, 2, 3)
		measurement.CertChainBytes = chain
		measurement.Curve = ""
		measurement.X25519 = false
		measurement.GroupUnobserved = true
		return measurement
	}
	failed := func(token string) AddressMeasurement {
		measurement := baseMeasurement(scanFixtureAddress, "tls_failed")
		connectMS := int64(3)
		measurement.ConnectMS = &connectMS
		measurement.Failure = token
		return measurement
	}
	negotiated := func(token string) AddressMeasurement {
		measurement := deploymentTLSFailed(scanFixtureAddress, "fixture", 1, true, true, false)
		measurement.Failure = token
		return measurement
	}

	for _, tc := range []struct {
		name         string
		profile      string
		status       string
		measurements []AddressMeasurement
		want         Compatibility
	}{
		{name: "complete destination with a measured chain is compatible", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{ok(&underLimit)}, want: CompatibilityCompatible},
		{name: "missing chain measurement on legacy is unknown capability", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{ok(nil)}, want: CompatibilityUnknownCapability},
		{name: "missing chain measurement on modern_pq is unknown capability", profile: EngineProfileModernPQ, status: "ok", measurements: []AddressMeasurement{ok(nil)}, want: CompatibilityUnknownCapability},
		{name: "unobserved modern_pq group descriptor with a measured chain is compatible", profile: EngineProfileModernPQ, status: "ok", measurements: []AddressMeasurement{unobservedGroup(&underLimit)}, want: CompatibilityCompatible},
		{name: "unobserved group descriptor is not accepted by legacy", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{unobservedGroup(&underLimit)}, want: CompatibilityUnknownCapability},
		{name: "missing required evidence outranks a sibling compatible sample", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{ok(&underLimit), ok(nil)}, want: CompatibilityUnknownCapability},
		{name: "chain within the legacy budget is compatible", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{ok(&underLimit)}, want: CompatibilityCompatible},
		{name: "chain over the legacy budget is protocol incompatible", profile: EngineProfileLegacy, status: "ok", measurements: []AddressMeasurement{ok(&limit)}, want: CompatibilityProtocolIncompatible},
		{name: "chain within the modern budget stays compatible", profile: EngineProfileModernPQ, status: "ok", measurements: []AddressMeasurement{ok(&limit)}, want: CompatibilityCompatible},
		{name: "chain over the modern budget is protocol incompatible", profile: EngineProfileModernPQ, status: "ok", measurements: []AddressMeasurement{ok(&modern)}, want: CompatibilityProtocolIncompatible},
		{name: "partial destination is unknown capability", profile: EngineProfileLegacy, status: "partial_evidence", measurements: []AddressMeasurement{ok(nil)}, want: CompatibilityUnknownCapability},
		{name: "tls 1.2 negotiation is protocol incompatible", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{negotiated("tls_version")}, want: CompatibilityProtocolIncompatible},
		{name: "wrong alpn is protocol incompatible", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{negotiated("alpn_mismatch")}, want: CompatibilityProtocolIncompatible},
		{name: "disallowed group is protocol incompatible", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{negotiated("curve_incompatible")}, want: CompatibilityProtocolIncompatible},
		{name: "generic refusal of the hybrid-offer hello is transport failure", profile: EngineProfileModernPQ, status: "tls_failed", measurements: []AddressMeasurement{failed("tls_handshake_failed")}, want: CompatibilityTransportFailure},
		{name: "certificate rejection is certificate failure", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("cert_verification_failed")}, want: CompatibilityCertificateFailure},
		{name: "handshake timeout is transport failure", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("tls_timeout")}, want: CompatibilityTransportFailure},
		{name: "generic peer alert is transport failure", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("tls_handshake_failed")}, want: CompatibilityTransportFailure},
		{name: "retry timeout is transport failure", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("retry_tls_timeout")}, want: CompatibilityTransportFailure},
		{name: "connect failure is transport failure", profile: EngineProfileLegacy, status: "connect_failed", measurements: []AddressMeasurement{func() AddressMeasurement {
			measurement := baseMeasurement(scanFixtureAddress, "connect_failed")
			measurement.Attempts = 1
			measurement.Failure = "connect_timeout"
			return measurement
		}()}, want: CompatibilityTransportFailure},
		{name: "inconclusive curve retry is unknown capability", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{negotiated("x25519_retry_inconclusive")}, want: CompatibilityUnknownCapability},
		{name: "helper without tls 1.3 is unknown capability", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("tls_unavailable")}, want: CompatibilityUnknownCapability},
		{name: "unsupported family is unknown capability", profile: EngineProfileLegacy, status: "family_unsupported", measurements: nil, want: CompatibilityUnknownCapability},
		{name: "measurement unavailable is unknown capability", profile: EngineProfileLegacy, status: "measurement_unavailable", measurements: nil, want: CompatibilityUnknownCapability},
		{name: "canceled is unknown capability", profile: EngineProfileLegacy, status: "canceled", measurements: nil, want: CompatibilityUnknownCapability},
		{name: "dns failure stays outside the vocabulary", profile: EngineProfileLegacy, status: "dns_failed", measurements: nil, want: ""},
		{name: "destination refusal stays outside the vocabulary", profile: EngineProfileLegacy, status: "rejected_destination", measurements: nil, want: ""},
		{name: "unattributed alert with measured negotiation is protocol incompatible", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{negotiated("mystery_token")}, want: CompatibilityProtocolIncompatible},
		{name: "unattributed alert without negotiation is unknown capability", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("mystery_token")}, want: CompatibilityUnknownCapability},
		{name: "conclusive rejection outranks a sibling positive sample", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{ok(&underLimit), negotiated("alpn_mismatch")}, want: CompatibilityProtocolIncompatible},
		{name: "unknown-capability token stays inconclusive beside a positive sample", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{ok(&underLimit), negotiated("tls_unavailable")}, want: CompatibilityUnknownCapability},
		{name: "transport failure outranks an unknown sibling", profile: EngineProfileLegacy, status: "tls_failed", measurements: []AddressMeasurement{failed("x25519_retry_inconclusive"), failed("tls_timeout")}, want: CompatibilityTransportFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveCompatibility(tc.profile, tc.status, tc.measurements)
			if got != tc.want {
				t.Fatalf("deriveCompatibility(%s, %q) = %q, want %q", tc.profile, tc.status, got, tc.want)
			}
			if tc.want != "" && !got.Valid() {
				t.Fatalf("class %q is not one of the defined compatibility values", got)
			}
			if got.Rejected() && tc.want != CompatibilityProtocolIncompatible && tc.want != CompatibilityCertificateFailure {
				t.Fatalf("class %q must never report itself as a conclusive rejection", got)
			}
		})
	}
}

// largeChainCertificate builds a leaf certificate padded with extra SAN entries
// until its DER length lands between the legacy and modern mirror budgets, so
// one fixture exercises both profile size limits.
func largeChainCertificate(t *testing.T, domain string) (tls.Certificate, *x509.CertPool, string, int) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Large Chain Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caBytes, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	names := make([]string, 0, 420)
	names = append(names, domain, "localhost")
	for i := 0; len(names) < 400; i++ {
		names = append(names, fmt.Sprintf("padding-host-%03d.example.test", i))
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafBytes, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	// The presented chain is the leaf alone; the fixture pads the leaf until
	// it lands inside the window between the two profile budgets.
	presentedBytes := len(leafBytes)
	if presentedBytes <= legacyMaxChainBytes || presentedBytes >= modernPQMaxChainBytes {
		t.Fatalf("large chain fixture presented leaf = %d bytes (CA %d), want strictly between %d and %d",
			presentedBytes, len(caBytes), legacyMaxChainBytes, modernPQMaxChainBytes)
	}
	path := writeTestCAFile(t, caBytes)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafBytes}, PrivateKey: leafKey}, pool, path, presentedBytes
}

// startLargeChainPeer serves the padded certificate over loopback TLS.
func startLargeChainPeer(t *testing.T, domain string) (*httptest.Server, string) {
	t.Helper()
	certificate, _, caFile, _ := largeChainCertificate(t, domain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, caFile
}

// startTLS12MaxPeer serves a target that negotiates only TLS 1.2, which both
// profiles reject conclusively.
func startTLS12MaxPeer(t *testing.T, domain string) (*httptest.Server, string) {
	t.Helper()
	return startScriptPeer(t, domain, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
	})
}

// startHybridRejectingPeer serves a peer that completes the classical X25519
// handshake but rejects any hello that carries the hybrid group: the profile
// difference between the two engine profiles.
func startHybridRejectingPeer(t *testing.T, domain string) (*httptest.Server, string) {
	t.Helper()
	return startScriptPeer(t, domain, func(config *tls.Config) {
		base := config.Clone()
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			for _, curve := range hello.SupportedCurves {
				if curve == tls.X25519MLKEM768 {
					return nil, errors.New("fixture rejects the hybrid-offering hello")
				}
			}
			chosen := base.Clone()
			chosen.GetConfigForClient = nil
			chosen.CurvePreferences = []tls.CurveID{tls.X25519}
			return chosen, nil
		}
	})
}

// TestDeploymentScanCompatibilityFixtures runs the shipped helper against
// loopback TLS fixtures through the whole deployment scan path and asserts the
// compatibility class, the profile it was validated for and the new evidence.
func TestDeploymentScanCompatibilityFixtures(t *testing.T) {
	domain := scanFixtureDomain
	peerFor := func(build func(*testing.T, string) (*httptest.Server, string)) *scriptDeployment {
		peer, caFile := build(t, domain)
		return &scriptDeployment{
			addresses: []netip.Addr{scanFixtureAddress},
			probe:     scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile),
		}
	}
	scan := func(t *testing.T, deployment DeploymentProbe, profile string) ScanResult {
		t.Helper()
		options := stubScanOptions(t, deployment, domain)
		options.EngineProfile = profile
		options.Timeout = 5 * time.Second
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("scan=%+v err=%v", report, err)
		}
		if report.EngineProfile != profile {
			t.Fatalf("report engine_profile = %q, want %q", report.EngineProfile, profile)
		}
		row := report.Results[0]
		if row.EngineProfile != profile {
			t.Fatalf("row engine_profile = %q, want %q", row.EngineProfile, profile)
		}
		return row
	}

	t.Run("classical X25519 target is compatible for both profiles", func(t *testing.T) {
		peer, caFile := startScriptPeer(t, domain, nil)
		legacyDeployment := &scriptDeployment{addresses: []netip.Addr{scanFixtureAddress}, probe: scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)}
		legacy := scan(t, legacyDeployment, EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible || !legacy.X25519 || legacy.Curve != "X25519" {
			t.Fatalf("legacy row = %+v, want a compatible classical X25519 observation", legacy)
		}
		if legacy.SampleCount != 1 || legacy.PQCapable != nil || legacy.GroupUnobserved {
			t.Fatalf("legacy row attempts=%d pq=%v unobserved=%t, want one classical handshake", legacy.SampleCount, legacy.PQCapable, legacy.GroupUnobserved)
		}
		modernDeployment := &scriptDeployment{addresses: []netip.Addr{scanFixtureAddress}, probe: scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)}
		modern := scan(t, modernDeployment, EngineProfileModernPQ)
		// The deciding handshake is the profile-shaped hybrid offer, and this
		// stack cannot name the accepted group (it uses its default group
		// list): the group is explicitly unobserved, never a classical claim.
		if modern.Status != "ok" || modern.Compatibility != CompatibilityCompatible ||
			modern.SampleCount != 2 || !modern.GroupUnobserved || modern.X25519 || modern.Curve != "" {
			t.Fatalf("modern_pq row = %+v, want a compatible deciding hybrid-offer observation with the group unobserved", modern)
		}
		if modern.PQCapable != nil {
			t.Fatalf("modern_pq pq_capable = %v, want no PQ observation from this stack", *modern.PQCapable)
		}
		if modern.CertChainBytes == nil || *modern.CertChainBytes <= 0 {
			t.Fatalf("modern_pq chain bytes = %v, want the presented chain length", modern.CertChainBytes)
		}
		if legacy.CertChainBytes == nil || *legacy.CertChainBytes != *modern.CertChainBytes {
			t.Fatalf("chain bytes legacy=%v modern=%v, want the same presented chain", derefInt(legacy.CertChainBytes), derefInt(modern.CertChainBytes))
		}
	})

	t.Run("TLS 1.2 only target is conclusively protocol incompatible", func(t *testing.T) {
		row := scan(t, peerFor(startTLS12MaxPeer), EngineProfileLegacy)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible || row.TLS13 {
			t.Fatalf("tls1.2-max row = %+v, want a conclusive protocol incompatibility", row)
		}
		if !strings.Contains(row.Reason, "unsupported TLS version") {
			t.Fatalf("reason = %q, want the measured TLS version rejection", row.Reason)
		}
		if !row.NegotiationMeasured || row.Addresses[0].Failure != "tls_version" {
			t.Fatalf("row = %+v, want the measured TLS 1.2 negotiation as evidence", row)
		}
	})

	t.Run("ALPN http/1.1 target is conclusively protocol incompatible", func(t *testing.T) {
		row := scan(t, peerFor(func(t *testing.T, _ string) (*httptest.Server, string) { return startWrongALPNPeer(t) }), EngineProfileLegacy)
		if row.Compatibility != CompatibilityProtocolIncompatible || row.Addresses[0].Failure != "alpn_mismatch" {
			t.Fatalf("alpn row = %+v, want a conclusive ALPN rejection", row)
		}
	})

	t.Run("P-256 only target is conclusively protocol incompatible for both profiles", func(t *testing.T) {
		peerForP256 := func(t *testing.T, domain string) (*httptest.Server, string) {
			return startScriptPeer(t, domain, func(config *tls.Config) {
				config.CurvePreferences = []tls.CurveID{tls.CurveP256}
			})
		}
		for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
			row := scan(t, peerFor(peerForP256), profile)
			if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
				row.Addresses[0].Failure != "curve_incompatible" || !row.CurveIncompatible || row.CurveInconclusive {
				t.Fatalf("%s P-256 row = %+v, want a conclusive curve incompatibility", profile, row)
			}
		}
	})

	t.Run("generic refusal of the hybrid-offer hello stays transport evidence", func(t *testing.T) {
		legacy := scan(t, peerFor(startHybridRejectingPeer), EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible {
			t.Fatalf("legacy row against the hybrid-rejecting peer = %+v, want compatible", legacy)
		}
		modern := scan(t, peerFor(startHybridRejectingPeer), EngineProfileModernPQ)
		// A generic alert after a completed classical gate is not affirmative
		// profile-specific evidence: it stays incomplete transport evidence.
		if modern.Status != "tls_failed" || modern.Compatibility != CompatibilityTransportFailure ||
			modern.Compatibility.Rejected() || modern.NegotiationMeasured || modern.SampleCount != 2 ||
			modern.Addresses[0].Failure != "tls_handshake_failed" {
			t.Fatalf("modern_pq row against the hybrid-rejecting peer = %+v, want a transport failure with no negotiated claim", modern)
		}
		if modern.ALPN != "" || modern.ALPNH2 {
			t.Fatalf("modern_pq row fabricated ALPN evidence from the gate attempt: %+v", modern)
		}
	})

	t.Run("chain over the profile budget is a profile difference", func(t *testing.T) {
		peer, caFile := startLargeChainPeer(t, domain)
		deployment := &scriptDeployment{addresses: []netip.Addr{scanFixtureAddress}, probe: scriptProbeForListener(t, peer.Listener.Addr().String(), domain, caFile)}
		legacy := scan(t, deployment, EngineProfileLegacy)
		if legacy.Status != "tls_failed" || legacy.Compatibility != CompatibilityProtocolIncompatible ||
			!strings.Contains(legacy.Reason, "exceeds the 8192-byte") {
			t.Fatalf("legacy row with a large chain = %+v, want a conclusive chain-budget rejection", legacy)
		}
		modern := scan(t, deployment, EngineProfileModernPQ)
		if modern.Status != "ok" || modern.Compatibility != CompatibilityCompatible {
			t.Fatalf("modern_pq row with the same chain = %+v, want compatible under the larger budget", modern)
		}
		if legacy.CertChainBytes == nil || modern.CertChainBytes == nil || *legacy.CertChainBytes != *modern.CertChainBytes {
			t.Fatalf("chain bytes legacy=%v modern=%v, want the same measured chain", derefInt(legacy.CertChainBytes), derefInt(modern.CertChainBytes))
		}
		if *legacy.CertChainBytes <= legacyMaxChainBytes || *legacy.CertChainBytes >= modernPQMaxChainBytes {
			t.Fatalf("measured chain = %d bytes, want the fixture inside the window between the two profile budgets",
				*legacy.CertChainBytes)
		}
	})

	t.Run("out-of-region candidate stays compatible in the deployment path", func(t *testing.T) {
		// scanFixtureRejected resolves to an address the fixture GeoDB does not
		// know: with geography descriptive, the candidate is measured and
		// compatible rather than vetoed.
		deployment := &stubDeployment{}
		options := stubScanOptions(t, deployment, scanFixtureRejected)
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("report=%+v err=%v", report, err)
		}
		row := report.Results[0]
		if row.Status == "rejected_geo_mismatch" {
			t.Fatalf("row = %+v, want no geographic rejection", row)
		}
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || deployment.measuredCount() != 1 {
			t.Fatalf("row = %+v measured=%d, want the out-of-region candidate measured and compatible",
				row, deployment.measuredCount())
		}
		if row.Country != "" || row.ASN != 0 {
			t.Fatalf("row country=%q asn=%d, want no fabricated geo metadata for an unknown address", row.Country, row.ASN)
		}
	})

	t.Run("untrusted certificate is a certificate failure with its kind", func(t *testing.T) {
		peer, _ := startScriptPeer(t, domain, nil)
		_, _, otherCA := generateTestCertificateCAFile(t, "other.example.test")
		deployment := &scriptDeployment{addresses: []netip.Addr{scanFixtureAddress}, probe: scriptProbeForListener(t, peer.Listener.Addr().String(), domain, otherCA)}
		row := scan(t, deployment, EngineProfileLegacy)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityCertificateFailure || row.CertFailureKind != certFailureUntrusted {
			t.Fatalf("untrusted certificate row = %+v, want certificate_failure with the untrusted kind", row)
		}
		if row.NegotiationMeasured || row.RTTMS != nil {
			t.Fatalf("row = %+v, want no fabricated negotiation or timing on a certificate rejection", row)
		}
	})
}

// TestDeploymentScanUnknownCapabilityIsNeverARejection covers the missing
// diagnostics cases: an unavailable helper, a session-capacity refusal, an
// unsupported family and an inconclusive curve retry are unknown capability,
// never a rejection and never selectable.
func TestDeploymentScanUnknownCapabilityIsNeverARejection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		timeout   time.Duration
		simulate  func(t *testing.T, address netip.Addr) AddressMeasurement
		wantClass Compatibility
		wantTerm  string
	}{
		{
			name:    "helper unavailable keeps the row unknown",
			timeout: 2 * time.Second,
			simulate: func(_ *testing.T, address netip.Addr) AddressMeasurement {
				measurement := baseMeasurement(address, "unavailable")
				measurement.Attempts = 1
				measurement.Reason = "deployment-host measurement timed out"
				return measurement
			},
			wantClass: CompatibilityUnknownCapability,
			wantTerm:  "timed out",
		},
		{
			name:    "unsupported address family is unknown capability",
			timeout: 2 * time.Second,
			simulate: func(_ *testing.T, address netip.Addr) AddressMeasurement {
				return deploymentFamilyUnsupported(address)
			},
			wantClass: CompatibilityUnknownCapability,
			wantTerm:  "not available on the deployment host",
		},
		{
			name:    "inconclusive curve retry is unknown capability",
			timeout: 2 * time.Second,
			simulate: func(_ *testing.T, address netip.Addr) AddressMeasurement {
				return deploymentTLSFailed(address, "X25519 retry inconclusive: tls handshake failed", 2, true, false, true)
			},
			wantClass: CompatibilityUnknownCapability,
			wantTerm:  "X25519 retry inconclusive",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deployment := &stubDeployment{
				measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					return tc.simulate(t, address), nil
				},
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.Timeout = tc.timeout
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if row.Compatibility != tc.wantClass || row.Compatibility.Rejected() {
				t.Fatalf("row = %+v, want %q and never a rejection", row, tc.wantClass)
			}
			if report.Outcome == OutcomeNoCompatibleTarget || report.Outcome == OutcomeMeasured {
				t.Fatalf("outcome = %s, want an incomplete scan rather than a verdict: %+v", report.Outcome, report)
			}
			if !strings.Contains(row.Reason, tc.wantTerm) {
				t.Fatalf("reason = %q, want %q", row.Reason, tc.wantTerm)
			}
		})
	}

	t.Run("session capacity refusal is unknown capability", func(t *testing.T) {
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return AddressMeasurement{}, fmt.Errorf("%w: peer busy", ssh.ErrSessionUnavailable)
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("report=%+v err=%v", report, err)
		}
		row := report.Results[0]
		if row.Status != "measurement_unavailable" || row.Compatibility != CompatibilityUnknownCapability ||
			row.Compatibility.Rejected() || report.Outcome == OutcomeNoCompatibleTarget {
			t.Fatalf("row = %+v outcome=%s, want a candidate-local unknown capability with no rejection", row, report.Outcome)
		}
		if !strings.Contains(row.Reason, "session capacity") {
			t.Fatalf("reason = %q, want the capacity refusal reason", row.Reason)
		}
	})
}

func derefInt(value *int) string {
	if value == nil {
		return "<absent>"
	}
	return fmt.Sprintf("%d", *value)
}

// TestScanSNIEngineProfileThreadsThroughScan pins that the resolved profile is
// recorded on the report and every row, that the probe receives it, and that an
// unknown profile is refused instead of probed with a different hello shape.
func TestScanSNIEngineProfileThreadsThroughScan(t *testing.T) {
	deployment := &stubDeployment{}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.EngineProfile = EngineProfileModernPQ
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if report.EngineProfile != EngineProfileModernPQ || report.Results[0].EngineProfile != EngineProfileModernPQ {
		t.Fatalf("report profile = %q row profile = %q, want modern_pq", report.EngineProfile, report.Results[0].EngineProfile)
	}
	if seen := deployment.measuredProfilesSeen(); len(seen) != 1 || seen[0] != EngineProfileModernPQ {
		t.Fatalf("measure profiles = %v, want the scan profile passed to every measurement", seen)
	}

	defaulted := &stubDeployment{}
	defaultOptions := stubScanOptions(t, defaulted, scanFixtureDomain)
	report, err = ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), defaultOptions)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("default profile report=%+v err=%v", report, err)
	}
	if report.EngineProfile != DefaultEngineProfile || report.Results[0].EngineProfile != DefaultEngineProfile {
		t.Fatalf("default profile = %q, want the documented default %q", report.EngineProfile, DefaultEngineProfile)
	}
	if seen := defaulted.measuredProfilesSeen(); len(seen) != 1 || seen[0] != EngineProfileLegacy {
		t.Fatalf("measure profiles = %v, want the default profile passed to the measurement", seen)
	}

	unknown := &stubDeployment{}
	unknownOptions := stubScanOptions(t, unknown, scanFixtureDomain)
	unknownOptions.EngineProfile = "mystery_profile"
	if _, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), unknownOptions); err == nil {
		t.Fatal("an unknown engine profile was scanned instead of refused")
	}
	if unknown.measuredCount() != 0 {
		t.Fatalf("unknown profile measured %d addresses, want none", unknown.measuredCount())
	}
}

// TestDeploymentMeasureReplyNewEvidenceFields accepts the new evidence shapes
// the helper emits and rejects inconsistent combinations.
func TestDeploymentMeasureReplyNewEvidenceFields(t *testing.T) {
	address := netip.MustParseAddr("11.0.0.1")
	valid := []struct {
		name   string
		fields map[string]any
		check  func(t *testing.T, measurement AddressMeasurement)
	}{
		{
			name: "ok with chain length",
			fields: map[string]any{"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3,
				"negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true,
				"alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 1200},
			check: func(t *testing.T, measurement AddressMeasurement) {
				if measurement.CertChainBytes == nil || *measurement.CertChainBytes != 1200 {
					t.Fatalf("chain bytes = %v, want 1200", measurement.CertChainBytes)
				}
			},
		},
		{
			name:   "certificate failure with kind",
			fields: map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "cert_verification_failed", "cert_failure_kind": certFailureExpired},
			check: func(t *testing.T, measurement AddressMeasurement) {
				if measurement.CertFailureKind != certFailureExpired || measurement.Failure != "cert_verification_failed" {
					t.Fatalf("measurement = %+v, want the expired certificate failure kind", measurement)
				}
			},
		},
		{
			name: "conclusive p256 attribution",
			fields: map[string]any{"status": "tls_failed", "attempts": 3, "connect_ms": 2, "tls_ms": 3,
				"failure": "curve_incompatible", "negotiation_measured": true, "tls13": true, "curve": "P-256",
				"x25519": false, "alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 900},
			check: func(t *testing.T, measurement AddressMeasurement) {
				if measurement.Failure != "curve_incompatible" || measurement.Curve != "P-256" || measurement.X25519 {
					t.Fatalf("measurement = %+v, want the P-256 attribution", measurement)
				}
			},
		},
		{
			name: "modern hybrid-offer ok with unobserved group",
			fields: map[string]any{"status": "ok", "attempts": 2, "connect_ms": 2, "tls_ms": 3,
				"negotiation_measured": true, "tls13": true, "group_unobserved": true,
				"alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 1200},
			check: func(t *testing.T, measurement AddressMeasurement) {
				if !measurement.GroupUnobserved || measurement.X25519 || measurement.Curve != "" ||
					measurement.CertChainBytes == nil || *measurement.CertChainBytes != 1200 {
					t.Fatalf("measurement = %+v, want an ok observation with the accepted group unobserved", measurement)
				}
			},
		},
		{
			name: "hybrid-offer alpn mismatch with unobserved group",
			fields: map[string]any{"status": "tls_failed", "attempts": 2, "connect_ms": 2, "tls_ms": 3,
				"failure": "alpn_mismatch", "negotiation_measured": true, "tls13": true,
				"group_unobserved": true, "alpn": "http/1.1", "alpn_h2": false, "cert_valid": true},
			check: func(t *testing.T, measurement AddressMeasurement) {
				if measurement.Failure != "alpn_mismatch" || !measurement.GroupUnobserved || measurement.X25519 ||
					measurement.ALPN != "http/1.1" {
					t.Fatalf("measurement = %+v, want the hybrid-offer ALPN mismatch with an unobserved group", measurement)
				}
			},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			measurement, err := parseMeasureReply(rawMeasureReply(t, address.String(), tc.fields), address)
			if err != nil {
				t.Fatalf("valid reply rejected: %v", err)
			}
			tc.check(t, measurement)
		})
	}

	for name, fields := range map[string]map[string]any{
		"certificate kind on a non-certificate failure": {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "alpn_mismatch", "negotiation_measured": true, "tls13": true, "alpn": "http/1.1", "alpn_h2": false, "cert_failure_kind": "untrusted"},
		"certificate kind on an unsupported family":     {"status": "family_unsupported", "attempts": 1, "failure": "family_unsupported", "cert_failure_kind": "expired"},
		"chain length on an unavailable measurement":    {"status": "unavailable", "attempts": 1, "cert_chain_bytes": 900},
		"unknown certificate kind":                      {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "cert_verification_failed", "cert_failure_kind": "malaformed"},
		"zero chain length":                             {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": 0},
		"oversized chain length":                        {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2", "alpn_h2": true, "cert_valid": true, "cert_chain_bytes": maxCertChainBytes + 1},
		"chain length without negotiation":              {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "tls_handshake_failed", "cert_chain_bytes": 1200},
		"chain length on a connect failure":             {"status": "connect_failed", "attempts": 1, "failure": "connect_failed", "cert_chain_bytes": 1200},
		"curve incompatibility without negotiation":     {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "curve_incompatible", "curve": "P-256"},
		"curve incompatibility with x25519":             {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "curve_incompatible", "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2", "alpn_h2": true},
		"curve incompatibility without p256":            {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "curve_incompatible", "negotiation_measured": true, "tls13": true, "curve": "", "x25519": false, "alpn": "h2", "alpn_h2": true},
		"retired hybrid hello rejection token":          {"status": "tls_failed", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "failure": "hybrid_hello_rejected", "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2", "alpn_h2": true},
		"hybrid hello rejection with p256 curve":        {"status": "tls_failed", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "failure": "hybrid_hello_rejected", "negotiation_measured": true, "tls13": true, "curve": "P-256", "x25519": false, "alpn": "h2", "alpn_h2": true},
		"unobserved group claiming x25519":              {"status": "ok", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "group_unobserved": true, "x25519": true, "alpn": "h2", "alpn_h2": true, "cert_valid": true},
		"unobserved group naming a curve":               {"status": "ok", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "group_unobserved": true, "curve": "X25519", "alpn": "h2", "alpn_h2": true, "cert_valid": true},
		"ok without any accepted group":                 {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "alpn": "h2", "alpn_h2": true, "cert_valid": true},
		"alpn mismatch unobserved group claims x25519":  {"status": "tls_failed", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "failure": "alpn_mismatch", "negotiation_measured": true, "tls13": true, "group_unobserved": true, "x25519": true, "alpn": "http/1.1", "alpn_h2": false},
		"connect failed retry token with duration":      {"status": "connect_failed", "attempts": 2, "connect_ms": 2, "failure": "retry_connect_failed"},
		"connect failed retry token with negotiation":   {"status": "connect_failed", "attempts": 2, "failure": "retry_connect_failed", "negotiation_measured": true},
		"connect failed retry token claiming a curve":   {"status": "connect_failed", "attempts": 2, "failure": "retry_connect_failed", "curve": "X25519", "x25519": true},
		"tls version rejection without negotiation":     {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "tls_version"},
		"tls version rejection with tls 1.3 measured":   {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "tls_version", "negotiation_measured": true, "tls13": true, "alpn": "h2", "alpn_h2": true},
		"unknown curve name":                            {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "alpn_mismatch", "negotiation_measured": true, "tls13": true, "curve": "CurveP384", "alpn": "http/1.1", "alpn_h2": false},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			if _, err := parseMeasureReply(rawMeasureReply(t, address.String(), fields), address); !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("inconsistent evidence accepted: %v", err)
			}
		})
	}
}
