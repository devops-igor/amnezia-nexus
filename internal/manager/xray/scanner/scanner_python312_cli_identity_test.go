package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// generateSANLeafCert issues a single leaf certificate from a fresh test CA
// with exactly the supplied DNS SANs. It returns the certificate, the CA file
// for the helper's SSL_CERT_FILE override, and the presented leaf DER size.
func generateSANLeafCert(t *testing.T, names ...string) (tls.Certificate, string, int) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SAN identity CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, writeTestCAFile(t, caDER), len(leafDER)
}

// startALPNSequencePeer starts a TLS 1.3 loopback peer whose per-connection
// ALPN preference is chosen by the accepted connection's handshake number.
func startALPNSequencePeer(t *testing.T, certificate tls.Certificate, nextProtos func(handshake int) []string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var total atomic.Int32
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			handshake := int(total.Add(1))
			return &tls.Config{
				Certificates: []tls.Certificate{certificate},
				NextProtos:   nextProtos(handshake),
				MinVersion:   tls.VersionTLS13,
			}, nil
		},
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, &total
}

// TestHelperPython312WildcardAndMixedCaseSANKeepOwnChain proves the host
// client's verification outcome admits the certificate names a real verifier
// accepts: a wildcard-only SAN covering the admitted host and a mixed-case SAN
// each keep their deciding exchange's own presented chain and compatible row,
// while a non-covering SAN is never promoted to a chain.
func TestHelperPython312WildcardAndMixedCaseSANKeepOwnChain(t *testing.T) {
	requireHostOpenssl(t)
	for _, tc := range []struct {
		name string
		sans []string
	}{
		{name: "wildcard-only SAN covering the admitted host", sans: []string{"*.example.test"}},
		{name: "mixed-case SAN matching the admitted host", sans: []string{"MeAsUrEd.ExAmPlE.TeSt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, caFile, leafBytes := generateSANLeafCert(t, tc.sans...)
			peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return certificate })
			measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
			if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != leafBytes {
				t.Fatalf("measurement = %+v, want ok with the presented %d-byte leaf DER", measurement, leafBytes)
			}
			if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
				measurement.Curve != "X25519" || !measurement.X25519 || !measurement.CertValid || measurement.Attempts != 1 {
				t.Fatalf("evidence = %+v, want verified TLS 1.3 h2 X25519 in one deciding exchange", measurement)
			}
			if total.Load() != 1 {
				t.Fatalf("peer saw %d handshakes, want only the one deciding exchange", total.Load())
			}
			row, report := python312Row(t, EngineProfileLegacy, measurement)
			if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
				t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
			}
		})
	}
	t.Run("non-covering SAN never promotes a chain", func(t *testing.T) {
		certificate, caFile, _ := generateSANLeafCert(t, "*.other.test")
		peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return certificate })
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.CertChainBytes != nil {
			t.Fatalf("measurement = %+v, want no chain promoted from a non-covering SAN", measurement)
		}
		if measurement.Status != "tls_failed" || measurement.Failure != "cert_verification_failed" ||
			measurement.CertFailureKind != certFailureHostname || measurement.NegotiationMeasured {
			t.Fatalf("measurement = %+v, want a hostname certificate failure", measurement)
		}
		if total.Load() < 1 {
			t.Fatal("fixture: the host client never reached the peer")
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status == "ok" || row.Compatibility != CompatibilityCertificateFailure ||
			row.CertChainBytes != nil || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a certificate failure without a chain", row, report.Outcome)
		}
	})
}

// TestHelperPython312CLIExchangeSettlesOwnALPN proves a complete verified
// profile-shaped host-client exchange decides from its own ALPN outcome: a
// selected http/1.1 (or an explicitly observed no ALPN) is a conclusive
// protocol incompatibility even when a later exchange would negotiate h2, and
// an h2 selection stays compatible even when a later exchange would see
// http/1.1.
func TestHelperPython312CLIExchangeSettlesOwnALPN(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	t.Run("CLI http/1.1 then a later h2 exchange is rejected from the CLI ALPN", func(t *testing.T) {
		peer, total := startALPNSequencePeer(t, short, func(handshake int) []string {
			if handshake == 1 {
				return []string{"http/1.1"}
			}
			return []string{"h2", "http/1.1"}
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "tls_failed" || measurement.Failure != "alpn_mismatch" ||
			!measurement.NegotiationMeasured || !measurement.TLS13 || measurement.ALPN != "http/1.1" || measurement.ALPNH2 ||
			measurement.Curve != "X25519" || !measurement.X25519 || measurement.Attempts != 1 {
			t.Fatalf("measurement = %+v, want the CLI exchange's own http/1.1 rejection in one attempt", measurement)
		}
		if measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("chain bytes = %v, want the same exchange's %d bytes", measurement.CertChainBytes, shortBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding CLI exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
			!row.Compatibility.Rejected() || row.ALPN != "http/1.1" || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a conclusive protocol rejection from the CLI ALPN", row, report.Outcome)
		}
		if !strings.Contains(row.Reason, `negotiated ALPN "http/1.1" instead of h2`) {
			t.Fatalf("reason = %q, want the negotiated ALPN named", row.Reason)
		}
	})
	t.Run("CLI h2 stays compatible when a later exchange would see http/1.1", func(t *testing.T) {
		peer, total := startALPNSequencePeer(t, short, func(handshake int) []string {
			if handshake == 1 {
				return []string{"h2", "http/1.1"}
			}
			return []string{"http/1.1"}
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes ||
			measurement.ALPN != "h2" || !measurement.ALPNH2 || measurement.Attempts != 1 {
			t.Fatalf("measurement = %+v, want the CLI exchange's own h2 measurement", measurement)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding CLI exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
		}
	})
	t.Run("modern_pq CLI http/1.1 then a later h2 exchange is rejected from its own ALPN", func(t *testing.T) {
		requireHostHybridOpenssl(t)
		peer, total := startALPNSequencePeer(t, short, func(handshake int) []string {
			if handshake == 1 {
				return []string{"http/1.1"}
			}
			return []string{"h2", "http/1.1"}
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "tls_failed" || measurement.Failure != "alpn_mismatch" ||
			!measurement.NegotiationMeasured || !measurement.TLS13 || measurement.ALPN != "http/1.1" || measurement.ALPNH2 ||
			!measurement.GroupUnobserved || measurement.X25519 || measurement.Curve != "" || measurement.Attempts != 1 {
			t.Fatalf("measurement = %+v, want the modern_pq CLI exchange's own http/1.1 rejection in one attempt", measurement)
		}
		if measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("chain bytes = %v, want the same exchange's %d bytes", measurement.CertChainBytes, shortBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding CLI exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileModernPQ, measurement)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
			!row.Compatibility.Rejected() || row.ALPN != "http/1.1" || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a conclusive modern_pq protocol rejection", row, report.Outcome)
		}
	})
	t.Run("explicitly observed no ALPN is a conclusive mismatch", func(t *testing.T) {
		peer, total := startALPNSequencePeer(t, short, func(int) []string { return nil })
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "tls_failed" || measurement.Failure != "alpn_mismatch" ||
			!measurement.NegotiationMeasured || !measurement.TLS13 || measurement.ALPN != "" || measurement.ALPNH2 ||
			measurement.Attempts != 1 {
			t.Fatalf("measurement = %+v, want the CLI exchange's explicit no-ALPN rejection", measurement)
		}
		if measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("chain bytes = %v, want the same exchange's %d bytes", measurement.CertChainBytes, shortBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding CLI exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible ||
			!row.Compatibility.Rejected() || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a conclusive protocol rejection for no ALPN", row, report.Outcome)
		}
	})
}

// TestHelperPython312CLIALPNUnprovenOutputStaysInconclusive proves incomplete
// host-client output is not read as an explicit no-ALPN outcome: a summary
// with no ALPN line, an empty protocol value or a malformed line leaves the
// chain unmeasured and the row inconclusive, never a protocol rejection.
func TestHelperPython312CLIALPNUnprovenOutputStaysInconclusive(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	base := cannedOpensslSummary(short.Certificate[0], legacyOffer, scanFixtureDomain,
		"Peer Temp Key: X25519, 253 bits", "Verify return code: 0 (ok)")
	peer, _, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	for _, tc := range []struct {
		name        string
		replacement string
	}{
		{name: "missing ALPN outcome line", replacement: ""},
		{name: "empty ALPN protocol value", replacement: "ALPN protocol: \n"},
		{name: "malformed ALPN protocol line", replacement: "ALPN protocol h2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "openssl.out")
			output := strings.Replace(base, "ALPN protocol: h2\n", tc.replacement, 1)
			if output == base {
				t.Fatal("fixture: canned summary has no ALPN line to replace")
			}
			if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
				t.Fatal(err)
			}
			argvFile := filepath.Join(dir, "openssl.argv")
			wrapper := filepath.Join(dir, "openssl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\nexit 0\n", argvFile, outPath)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			if measurement.CertChainBytes != nil && *measurement.CertChainBytes == shortBytes {
				t.Fatalf("measurement = %+v, want the unproven summary not promoted into a chain", measurement)
			}
			if measurement.Status == "ok" || measurement.CertChainBytes != nil {
				t.Fatalf("measurement = %+v, want no chain and no ok from unproven ALPN output", measurement)
			}
			row, report := python312Row(t, EngineProfileLegacy, measurement)
			if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability ||
				row.Compatibility.Rejected() || report.Outcome == OutcomeMeasured {
				t.Fatalf("row = %+v outcome = %s, want inconclusive unknown capability (never compatible or rejected)", row, report.Outcome)
			}
		})
	}
}
