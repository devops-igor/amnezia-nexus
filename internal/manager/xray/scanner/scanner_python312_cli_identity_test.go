package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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

// fallbackAccessorUnofferedPrefix makes the Python below-3.13 fallback's
// public ALPN accessor report a value the client never offered.
const fallbackAccessorUnofferedPrefix = `
import ssl as _bad_ssl


def _fixture_unoffered_alpn(self):
    return "h3"


_bad_ssl.SSLSocket.selected_alpn_protocol = _fixture_unoffered_alpn
`

// fallbackAccessorDecodeErrorPrefix makes the public ALPN accessor raise the
// same decode error a non-UTF-8 selected protocol produces.
const fallbackAccessorDecodeErrorPrefix = `
import ssl as _bad_ssl


def _fixture_alpn_decode_error(self):
    raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


_bad_ssl.SSLSocket.selected_alpn_protocol = _fixture_alpn_decode_error
`

// fallbackAccessorNonePrefix makes the public ALPN accessor report a genuine
// no-ALPN selection (None), which stays an affirmative no-ALPN outcome.
const fallbackAccessorNonePrefix = `
import ssl as _bad_ssl


def _fixture_no_alpn(self):
    return None


_bad_ssl.SSLSocket.selected_alpn_protocol = _fixture_no_alpn
`

// cliALPNBoundaryOutcome names the expected terminal outcome of one ALPN
// boundary row.
type cliALPNBoundaryOutcome int

const (
	cliALPNBoundaryInconclusive cliALPNBoundaryOutcome = iota
	cliALPNBoundaryMeasured
	cliALPNBoundaryFallbackUnproven
	cliALPNBoundaryFallbackNoALPN
	cliALPNBoundaryTruncated
)

// TestHelperPython312CLIALPNUnprovenOutputStaysInconclusive drives the shipped
// below-3.13 helper, its JSON decoder and ScanSNI with one source-shaped stdout
// prefix and a healthy local h2 fallback; each arm varies only the ALPN/stream
// boundary, and the positive counterfactual proves conflicting post-fence
// output never changes an otherwise valid first-frame measurement.
func TestHelperPython312CLIALPNUnprovenOutputStaysInconclusive(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	const validGroup = "Peer Temp Key: X25519, 253 bits"
	const okVerify = "Verify return code: 0 (ok)"
	validEE := opensslH2EncryptedExtensions()
	summaryWith := func(alpnLine string) string {
		return opensslSummaryFrame(short.Certificate[0], alpnLine, scanFixtureDomain, validGroup, okVerify)
	}
	base := opensslHandshakeTrace(legacyOffer, validEE) + summaryWith("ALPN protocol: h2")
	withWireEE := func(ee []byte, alpnLine string) string {
		return opensslHandshakeTrace(legacyOffer, ee) + summaryWith(alpnLine)
	}
	replaceOnce := func(t *testing.T, source, old, replacement string) string {
		t.Helper()
		mutated := strings.Replace(source, old, replacement, 1)
		if mutated == source {
			t.Fatalf("fixture: %q not found in base output", old)
		}
		return mutated
	}
	const postFenceConflict = "---\nCertificate chain\n 0 s:CN=other.example.test\n   i:CN=other.example.test\n" +
		"   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256\n" +
		"   v:NotBefore: Jan 1 00:00:00 2026 GMT; NotAfter: Jan 2 00:00:00 2026 GMT\n" +
		"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n---\nServer certificate\n" +
		"subject=CN=other.example.test\nissuer=CN=other.example.test\n---\n" +
		"SSL handshake has read 1 bytes and written 1 bytes\nVerification: OK\n" +
		"Verified peername: other.example.test\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n" +
		"ALPN protocol: http/1.1\nEarly data was not sent\nVerify return code: 0 (ok)\n---\nNo ALPN negotiated\n"
	const postFenceStderr = "ALPN protocol: http/1.1\n---\nCertificate chain\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	// fallbackOutput leaves the first frame without an ALPN line, so the CLI
	// contributes nothing and the healthy local fallback handshake decides.
	fallbackOutput := func(t *testing.T) string {
		return replaceOnce(t, base, "ALPN protocol: h2\n", "")
	}
	ticketTrace := func() string {
		ticket := syntheticTLSHandshake(4, []byte{0x00, 0x00, 0x00, 0x00})
		record := opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x20}) +
			opensslMsgBlock("<<< TLS 1.3, InnerContent [length 0001]", []byte{0x16}) +
			opensslMsgBlock(fmt.Sprintf("<<< TLS 1.3, Handshake [length %04x], NewSessionTicket", len(ticket)), ticket) +
			"---\nPost-Handshake New Session Ticket arrived:\nSSL-Session:\n    Protocol  : TLSv1.3\n    Max Early Data: 0\n---\n"
		return opensslHandshakeTrace(legacyOffer, validEE) + record + summaryWith("ALPN protocol: h2")
	}
	rows := []struct {
		name   string
		output func(*testing.T) string
		stderr string
		prefix string
		want   cliALPNBoundaryOutcome
	}{
		{
			name:   "missing ALPN outcome line",
			output: func(*testing.T) string { return opensslHandshakeTrace(legacyOffer, validEE) + summaryWith("") },
			want:   cliALPNBoundaryInconclusive,
		},
		{
			name: "empty ALPN protocol value",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "ALPN protocol: \n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "malformed ALPN protocol line",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "ALPN protocol h2\n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "nonempty invalid ALPN value",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "ALPN protocol: h3\n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "identical duplicate ALPN line inside the frame",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "ALPN protocol: h2\nALPN protocol: h2\n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "conflicting duplicate ALPN line inside the frame",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "ALPN protocol: h2\nALPN protocol: http/1.1\n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "valid-looking ALPN line only after the fence",
			output: func(t *testing.T) string {
				return replaceOnce(t, base, "ALPN protocol: h2\n", "") + "ALPN protocol: h2\n"
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "wire EncryptedExtensions selects an unoffered protocol",
			output: func(*testing.T) string {
				return withWireEE(syntheticEncryptedExtensions(syntheticTLSExtension(16, syntheticALPNProtocols("h3"))), "ALPN protocol: h2")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "rendered h2 disagrees with wire http/1.1 selection",
			output: func(*testing.T) string {
				return withWireEE(syntheticEncryptedExtensions(syntheticTLSExtension(16, syntheticALPNProtocols("http/1.1"))), "ALPN protocol: h2")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "wire EncryptedExtensions has no ALPN while rendered text claims h2",
			output: func(*testing.T) string {
				return withWireEE(syntheticEncryptedExtensions(), "ALPN protocol: h2")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "wire EncryptedExtensions repeats the ALPN extension",
			output: func(*testing.T) string {
				alpnExtension := syntheticTLSExtension(16, syntheticALPNProtocols("h2"))
				return withWireEE(syntheticEncryptedExtensions(alpnExtension, alpnExtension), "ALPN protocol: h2")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "wire ALPN extension lists two protocols",
			output: func(*testing.T) string {
				return withWireEE(syntheticEncryptedExtensions(syntheticTLSExtension(16, syntheticALPNProtocols("h2", "http/1.1"))), "ALPN protocol: h2")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name:   "fallback ALPN accessor returns an unoffered value",
			output: fallbackOutput,
			prefix: fallbackAccessorUnofferedPrefix,
			want:   cliALPNBoundaryFallbackUnproven,
		},
		{
			name:   "fallback ALPN accessor decode error",
			output: fallbackOutput,
			prefix: fallbackAccessorDecodeErrorPrefix,
			want:   cliALPNBoundaryFallbackUnproven,
		},
		{
			name:   "fallback ALPN accessor genuine None settles explicit no-ALPN",
			output: fallbackOutput,
			prefix: fallbackAccessorNonePrefix,
			want:   cliALPNBoundaryFallbackNoALPN,
		},
		{
			name:   "traced post-handshake ticket record before the summary is skipped",
			output: func(*testing.T) string { return ticketTrace() },
			want:   cliALPNBoundaryMeasured,
		},
		{
			name: "malformed ticket record before the summary stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, ticketTrace(), "    Max Early Data: 0\n---\n", "    Max Early Data: 0\n")
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "unterminated final frame line is not evidence",
			output: func(t *testing.T) string {
				return strings.TrimSuffix(base, "---\n") + "---"
			},
			want: cliALPNBoundaryInconclusive,
		},
		{
			name: "retained prefix cap before a complete frame stays unproven",
			output: func(t *testing.T) string {
				huge := strings.Repeat("A", 2*1024*1024+1024)
				return replaceOnce(t, base, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\n"+huge+"\n")
			},
			want: cliALPNBoundaryTruncated,
		},
		{
			name:   "valid first frame h2 with conflicting post-fence stdout and stderr stays measured",
			output: func(*testing.T) string { return base + postFenceConflict },
			stderr: postFenceStderr,
			want:   cliALPNBoundaryMeasured,
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "openssl.out")
			if err := os.WriteFile(outPath, []byte(tc.output(t)), 0o600); err != nil {
				t.Fatal(err)
			}
			errPath := filepath.Join(dir, "openssl.err")
			if err := os.WriteFile(errPath, []byte(tc.stderr), 0o600); err != nil {
				t.Fatal(err)
			}
			argvFile := filepath.Join(dir, "openssl.argv")
			wrapper := filepath.Join(dir, "openssl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\ncat %q >&2\nexit 0\n", argvFile, outPath, errPath)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
			measurement := measurePeer(t, python312StackPrefix+tc.prefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			switch tc.want {
			case cliALPNBoundaryMeasured:
				if measurement.Status != "ok" || measurement.Failure != "" ||
					measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes ||
					!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
					!measurement.X25519 || measurement.Curve != "X25519" || !measurement.CertValid || measurement.Attempts != 1 ||
					measurement.ConnectMS == nil || measurement.TLSMS == nil {
					t.Fatalf("measurement = %+v, want the first frame measured/compatible with its own %d-byte DER in one attempt", measurement, shortBytes)
				}
				if total.Load() != 0 {
					t.Fatalf("peer saw %d fallback handshakes, want none after a valid first frame", total.Load())
				}
				row, report := python312Row(t, EngineProfileLegacy, measurement)
				if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured ||
					row.CertChainBytes == nil || *row.CertChainBytes != shortBytes {
					t.Fatalf("row = %+v outcome = %s, want a measured compatible row with its own DER", row, report.Outcome)
				}
			case cliALPNBoundaryFallbackUnproven:
				if measurement.CertChainBytes != nil || measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
					!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.CertValid || !measurement.X25519 || measurement.Curve != "X25519" ||
					measurement.ALPN != "" || measurement.ALPNH2 || measurement.Attempts != 2 ||
					measurement.ConnectMS == nil || measurement.TLSMS == nil {
					t.Fatalf("measurement = %+v, want an unproven fallback ALPN with version/certificate/curve evidence kept and no ALPN claim", measurement)
				}
				if total.Load() != 1 {
					t.Fatalf("peer saw %d handshakes, want only the fallback handshake", total.Load())
				}
				row, report := python312Row(t, EngineProfileLegacy, measurement)
				if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility.Rejected() ||
					report.Outcome != OutcomeFailed || row.ALPN != "" || row.ALPNH2 || !row.NegotiationMeasured || !row.TLS13 || !row.X25519 {
					t.Fatalf("row = %+v outcome = %s, want an inconclusive row keeping version/curve evidence without an ALPN claim", row, report.Outcome)
				}
			case cliALPNBoundaryFallbackNoALPN:
				if measurement.CertChainBytes != nil || measurement.Status != "tls_failed" || measurement.Failure != "alpn_mismatch" ||
					!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.CertValid || !measurement.X25519 || measurement.Curve != "X25519" ||
					measurement.ALPN != "" || measurement.ALPNH2 || measurement.Attempts != 2 {
					t.Fatalf("measurement = %+v, want the genuine no-ALPN fallback accessor settled as alpn_mismatch", measurement)
				}
				if total.Load() != 1 {
					t.Fatalf("peer saw %d handshakes, want only the fallback handshake", total.Load())
				}
				row, report := python312Row(t, EngineProfileLegacy, measurement)
				if row.Status != "tls_failed" || row.Compatibility != CompatibilityProtocolIncompatible || !row.Compatibility.Rejected() ||
					report.Outcome != OutcomeNoCompatibleTarget {
					t.Fatalf("row = %+v outcome = %s, want the explicit no-ALPN outcome to stay a conclusive rejection", row, report.Outcome)
				}
			case cliALPNBoundaryTruncated:
				// Reaching the collector's retained prefix bound makes the
				// exchange inconclusive even beside a healthy fallback: the
				// terminal unavailable observation carries one established
				// attempt, no chain, ALPN, timing or negotiation evidence and
				// makes no second handshake.
				if measurement.CertChainBytes != nil || measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
					measurement.NegotiationMeasured || measurement.TLS13 || measurement.ALPN != "" || measurement.ALPNH2 ||
					measurement.Attempts != 1 || measurement.TLSMS != nil {
					t.Fatalf("measurement = %+v, want the terminal unavailable result from a capped collector prefix", measurement)
				}
				if total.Load() != 0 {
					t.Fatalf("peer saw %d fallback handshakes, want none after a capped collector prefix", total.Load())
				}
				row, report := python312Row(t, EngineProfileLegacy, measurement)
				if row.Status != "tls_failed" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility.Rejected() ||
					report.Outcome != OutcomeFailed || row.CertChainBytes != nil || row.NegotiationMeasured || row.ALPN != "" ||
					row.TLS13 || row.RTTMS != nil {
					t.Fatalf("row = %+v outcome = %s, want an inconclusive unknown capability row without TLS evidence", row, report.Outcome)
				}
			default:
				if measurement.CertChainBytes != nil || measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
					!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
					measurement.Attempts != 2 {
					t.Fatalf("measurement = %+v, want unproven CLI output with only the healthy h2 fallback (tls_unavailable, 2 attempts)", measurement)
				}
				if total.Load() != 1 {
					t.Fatalf("peer saw %d handshakes, want only the healthy h2 fallback", total.Load())
				}
				row, report := python312Row(t, EngineProfileLegacy, measurement)
				if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility.Rejected() ||
					report.Outcome != OutcomeFailed || row.CertChainBytes != nil {
					t.Fatalf("row = %+v outcome = %s, want inconclusive unknown capability and a failed report", row, report.Outcome)
				}
			}
			if got := strings.Join(readRecordedArgv(t, argvFile), " "); !strings.Contains(got, "-nameopt RFC2253") || !strings.Contains(got, "-msg") {
				t.Fatalf("recorded argv = %q, want the single deciding exchange arguments", got)
			}
		})
	}
}

// startCurveSequencePeer starts a TLS 1.3 loopback peer with the supplied curve
// preferences, so a hybrid-offering client is answered with a HelloRetryRequest
// when the server selects the classical group it prefers.
func startCurveSequencePeer(t *testing.T, curves []tls.CurveID, selectCert func(handshake int, hybrid bool) tls.Certificate) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var total atomic.Int32
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2", "http/1.1"},
		CurvePreferences: curves,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			handshake := int(total.Add(1))
			selected := selectCert(handshake, helloOffersHybridGroup(hello))
			return &selected, nil
		},
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, &total
}

// TestHelperPython312ModernHelloRetryRequestMeasuresOwnChain proves the trace
// reader admits a single HelloRetryRequest and second profile-matching
// ClientHello on the same connection.
func TestHelperPython312ModernHelloRetryRequestMeasuresOwnChain(t *testing.T) {
	requireHostHybridOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	peer, total := startCurveSequencePeer(t, []tls.CurveID{tls.X25519}, func(int, bool) tls.Certificate { return short })
	measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
	if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes ||
		!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || !measurement.GroupUnobserved ||
		measurement.Curve != "" || measurement.X25519 || measurement.Attempts != 1 {
		t.Fatalf("measurement = %+v, want the HRR exchange measured with its own %d-byte chain in one attempt", measurement, shortBytes)
	}
	if total.Load() < 1 {
		t.Fatal("fixture: the host client never reached the peer")
	}
	row, report := python312Row(t, EngineProfileModernPQ, measurement)
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
		t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
	}
}

// TestHelperPython312OpenSSL30RetainedGrammarMeasuresLegacy anchors the legacy
// OpenSSL 3.0 output grammar with real retained stdout captured from an Ubuntu
// 24.04 Python 3.12.3 / OpenSSL 3.0.13 client against a loopback TLS peer for
// the admitted fixture name.
func TestHelperPython312OpenSSL30RetainedGrammarMeasuresLegacy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "openssl30_legacy_h2.txt"))
	if err != nil {
		t.Fatalf("read retained OpenSSL 3.0 fixture: %v", err)
	}
	output := string(raw)
	if !strings.Contains(output, "Server Temp Key: X25519, 253 bits") {
		t.Fatal("fixture: retained OpenSSL 3.0 stdout is missing the legacy group line it anchors")
	}
	certStart := strings.Index(output, "-----BEGIN CERTIFICATE-----")
	if certStart < 0 {
		t.Fatal("fixture: retained OpenSSL 3.0 stdout has no certificate")
	}
	block, _ := pem.Decode([]byte(output[certStart:]))
	if block == nil {
		t.Fatal("fixture: retained OpenSSL 3.0 certificate does not decode")
	}
	presentedBytes := len(block.Bytes)
	short, _, caFile, _, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "openssl30.out")
	if err := os.WriteFile(outPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	argvFile := filepath.Join(dir, "openssl.argv")
	wrapper := filepath.Join(dir, "openssl")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\nexit 0\n", argvFile, outPath)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
	if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != presentedBytes ||
		!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
		!measurement.X25519 || measurement.Curve != "X25519" || !measurement.CertValid || measurement.Attempts != 1 ||
		measurement.ConnectMS == nil || measurement.TLSMS == nil {
		t.Fatalf("measurement = %+v, want the retained OpenSSL 3.0 exchange measured with its own %d-byte chain in one attempt", measurement, presentedBytes)
	}
	if total.Load() != 0 {
		t.Fatalf("peer saw %d fallback handshakes, want none from the retained CLI exchange", total.Load())
	}
	row, report := python312Row(t, EngineProfileLegacy, measurement)
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured ||
		row.CertChainBytes == nil || *row.CertChainBytes != presentedBytes {
		t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
	}
}
