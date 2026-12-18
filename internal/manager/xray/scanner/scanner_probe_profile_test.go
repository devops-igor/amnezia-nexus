package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// tunneledPeer starts a loopback TLS endpoint the tunneled probe path dials
// through a controlled DialContext, with a certificate the fixture CA trusts.
func tunneledPeer(t *testing.T, configure func(*tls.Config)) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	certificate, pool := generateTestCertificate(t, scanFixtureDomain)
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	if configure != nil {
		configure(peer.TLS)
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, pool
}

// scanTunneledProbe runs the tunneled (target revalidation) probe path for one
// profile against a loopback fixture.
func scanTunneledProbe(t *testing.T, peer *httptest.Server, rootCAs *x509.CertPool, profile string) ScanResult {
	t.Helper()
	options := ScannerOptions{
		Concurrency:   1,
		Timeout:       5 * time.Second,
		Inventory:     testInventory(t, scanFixtureDomain),
		EngineProfile: profile,
		GeoDB:         scanFixtureGeoDB(),
		RootCAs:       rootCAs,
		ResolveDomain: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("11.0.0.1")}, nil
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("tunneled scan=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.EngineProfile != profile || report.EngineProfile != profile {
		t.Fatalf("profile row=%q report=%q, want %q", row.EngineProfile, report.EngineProfile, profile)
	}
	return row
}

// expiredCertificate creates a certificate the fixture CA signed whose validity
// window already ended, so the verifier reports an expired rejection.
func expiredCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Expired Test CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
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
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: scanFixtureDomain},
		DNSNames:              []string{scanFixtureDomain, "localhost"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafBytes, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafBytes}, PrivateKey: leafKey}, pool
}

// TestTunneledProbeProfileAwareFixtures covers the tunneled probe path's
// profile-aware classification: the classical gate, the modern_pq hybrid-hello
// hello, the TLS 1.2 and P-256 attributions, ALPN and the certificate failure
// kinds.
func TestTunneledProbeProfileAwareFixtures(t *testing.T) {
	t.Run("default TLS 1.3 target is compatible for both profiles", func(t *testing.T) {
		peer, pool := tunneledPeer(t, nil)
		legacy := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible ||
			!legacy.X25519 || legacy.Curve != "X25519" || legacy.SampleCount != 1 || legacy.PQCapable != nil {
			t.Fatalf("legacy row = %+v, want a compatible classical observation without a PQ claim", legacy)
		}
		modern := scanTunneledProbe(t, peer, pool, EngineProfileModernPQ)
		// The deciding handshake is the hybrid offer, and this peer negotiates
		// the hybrid group on it: the recorded evidence is that attempt's.
		if modern.Status != "ok" || modern.Compatibility != CompatibilityCompatible ||
			modern.SampleCount != 2 || modern.X25519 || modern.Curve != "X25519MLKEM768" {
			t.Fatalf("modern_pq row = %+v, want the deciding hybrid-offer negotiation recorded", modern)
		}
		if modern.PQCapable == nil || !*modern.PQCapable {
			t.Fatalf("modern_pq pq_capable = %v, want the negotiated hybrid group recorded", modern.PQCapable)
		}
		if modern.CertChainBytes == nil || *modern.CertChainBytes <= 0 {
			t.Fatalf("modern_pq chain bytes = %v, want the presented chain length", modern.CertChainBytes)
		}
	})

	t.Run("classical-only responder tolerates the hybrid offer", func(t *testing.T) {
		peer, pool := tunneledPeer(t, func(config *tls.Config) {
			config.CurvePreferences = []tls.CurveID{tls.X25519}
		})
		legacy := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible {
			t.Fatalf("legacy row = %+v, want compatible", legacy)
		}
		modern := scanTunneledProbe(t, peer, pool, EngineProfileModernPQ)
		if modern.Status != "ok" || modern.Compatibility != CompatibilityCompatible ||
			!modern.X25519 || modern.Curve != "X25519" || modern.SampleCount != 2 {
			t.Fatalf("modern_pq row against a classical-only responder = %+v, want a compatible X25519 decision", modern)
		}
		if modern.PQCapable == nil || *modern.PQCapable {
			t.Fatalf("modern_pq pq_capable = %v, want the negotiated classical fallback recorded as not PQ", modern.PQCapable)
		}
	})

	t.Run("TLS 1.2 only target is conclusively protocol incompatible", func(t *testing.T) {
		peer, pool := tunneledPeer(t, func(config *tls.Config) {
			config.MinVersion = tls.VersionTLS12
			config.MaxVersion = tls.VersionTLS12
		})
		row := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
			row.TLS13 || !row.NegotiationMeasured || row.SampleCount != 2 {
			t.Fatalf("tls1.2-max row = %+v, want a conclusive measured TLS version rejection", row)
		}
	})

	t.Run("P-256 only target is conclusively protocol incompatible", func(t *testing.T) {
		peer, pool := tunneledPeer(t, func(config *tls.Config) {
			config.CurvePreferences = []tls.CurveID{tls.CurveP256}
		})
		row := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
			!row.CurveIncompatible || row.CurveInconclusive || row.Curve != "P-256" || row.SampleCount != 3 {
			t.Fatalf("P-256 row = %+v, want a conclusive attribution after three attempts", row)
		}
	})

	t.Run("ALPN http/1.1 target is conclusively protocol incompatible", func(t *testing.T) {
		peer, pool := tunneledPeer(t, func(config *tls.Config) {
			config.NextProtos = []string{"http/1.1"}
		})
		row := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if row.Compatibility != CompatibilityProtocolIncompatible || row.ALPN != "http/1.1" {
			t.Fatalf("alpn row = %+v, want a conclusive ALPN rejection", row)
		}
	})

	t.Run("generic refusal of the hybrid-offer hello stays transport evidence", func(t *testing.T) {
		peer, pool := tunneledPeer(t, func(config *tls.Config) {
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
		legacy := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
		if legacy.Status != "ok" || legacy.Compatibility != CompatibilityCompatible {
			t.Fatalf("legacy row = %+v, want compatible against the hybrid-rejecting peer", legacy)
		}
		modern := scanTunneledProbe(t, peer, pool, EngineProfileModernPQ)
		// A generic alert after a completed classical gate is incomplete
		// evidence, never an affirmative protocol rejection.
		if modern.Status != "tls_failed" || modern.Compatibility != CompatibilityTransportFailure ||
			modern.Compatibility.Rejected() || modern.NegotiationMeasured || modern.SampleCount != 2 {
			t.Fatalf("modern_pq row = %+v, want an incomplete transport failure", modern)
		}
		if modern.ALPN != "" || modern.ALPNH2 || !strings.Contains(modern.Reason, "tls handshake failed") {
			t.Fatalf("modern_pq row fabricated gate evidence: %+v", modern)
		}
	})

	t.Run("certificate failure kinds are split in evidence", func(t *testing.T) {
		t.Run("untrusted", func(t *testing.T) {
			peer, _ := tunneledPeer(t, nil)
			_, otherPool := generateTestCertificate(t, "other.example.test")
			row := scanTunneledProbe(t, peer, otherPool, EngineProfileLegacy)
			if row.Compatibility != CompatibilityCertificateFailure || row.CertFailureKind != certFailureUntrusted {
				t.Fatalf("row = %+v, want certificate_failure with the untrusted kind", row)
			}
		})
		t.Run("hostname", func(t *testing.T) {
			otherCertificate, otherPool := generateTestCertificate(t, "other.example.test")
			peer := httptest.NewUnstartedServer(http.NotFoundHandler())
			peer.TLS = &tls.Config{
				Certificates: []tls.Certificate{otherCertificate},
				NextProtos:   []string{"h2", "http/1.1"},
				MinVersion:   tls.VersionTLS13,
			}
			peer.StartTLS()
			t.Cleanup(peer.Close)
			row := scanTunneledProbe(t, peer, otherPool, EngineProfileLegacy)
			if row.Compatibility != CompatibilityCertificateFailure || row.CertFailureKind != certFailureHostname {
				t.Fatalf("row = %+v, want certificate_failure with the hostname kind", row)
			}
		})
		t.Run("expired", func(t *testing.T) {
			certificate, pool := expiredCertificate(t)
			peer := httptest.NewUnstartedServer(http.NotFoundHandler())
			peer.TLS = &tls.Config{
				Certificates: []tls.Certificate{certificate},
				NextProtos:   []string{"h2", "http/1.1"},
				MinVersion:   tls.VersionTLS13,
			}
			peer.StartTLS()
			t.Cleanup(peer.Close)
			row := scanTunneledProbe(t, peer, pool, EngineProfileLegacy)
			if row.Compatibility != CompatibilityCertificateFailure || row.CertFailureKind != certFailureExpired {
				t.Fatalf("row = %+v, want certificate_failure with the expired kind", row)
			}
		})
	})
}

// TestTunneledProbeDialFailureIsTransportFailure keeps a transport failure out
// of the rejection vocabulary: a probe whose dial fails never proves the target
// incompatible.
func TestTunneledProbeDialFailureIsTransportFailure(t *testing.T) {
	options := ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, scanFixtureDomain),
		GeoDB:       scanFixtureGeoDB(),
		ResolveDomain: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("11.0.0.1")}, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "tls_failed" || row.Compatibility != CompatibilityTransportFailure || row.Compatibility.Rejected() {
		t.Fatalf("row = %+v, want a transport failure that is never a rejection", row)
	}
	if report.Outcome == OutcomeNoCompatibleTarget || report.Outcome == OutcomeMeasured {
		t.Fatalf("outcome = %s, want an incomplete scan", report.Outcome)
	}
}
