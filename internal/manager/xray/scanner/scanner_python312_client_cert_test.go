package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startClientAuthPeer starts a TLS 1.3 loopback peer presenting one chain and
// using the supplied client-certificate policy. The counter records every
// handshake that reached the peer.
func startClientAuthPeer(t *testing.T, certificate tls.Certificate, auth tls.ClientAuthType) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var total atomic.Int32
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{tls.X25519},
		ClientAuth:       auth,
		Certificates:     []tls.Certificate{certificate},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			total.Add(1)
			return nil, nil
		},
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, &total
}

// clientAuthPeerResult reports what the loopback peer observed for the one
// accepted TLS connection.
type clientAuthPeerResult struct {
	err       error
	alpn      string
	peerCerts int
}

// startOpenClientAuthPeer starts a TLS 1.3 loopback peer that requests an
// optional client certificate, disables session tickets and keeps every
// accepted connection open and unread, so the host client's post-handshake
// shutdown sees a silent open peer instead of a server-initiated close.
func startOpenClientAuthPeer(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, <-chan clientAuthPeerResult) {
	t.Helper()
	var total atomic.Int32
	peer, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		CurvePreferences:       []tls.CurveID{tls.X25519},
		ClientAuth:             tls.RequestClientCert,
		Certificates:           []tls.Certificate{certificate},
		SessionTicketsDisabled: true,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			total.Add(1)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("listen open client-auth peer: %v", err)
	}
	results := make(chan clientAuthPeerResult, 4)
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		_ = peer.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	go func() {
		for {
			raw, err := peer.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, raw)
			mu.Unlock()
			go func(conn *tls.Conn) {
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				handshakeErr := conn.Handshake()
				state := conn.ConnectionState()
				results <- clientAuthPeerResult{err: handshakeErr, alpn: state.NegotiatedProtocol, peerCerts: len(state.PeerCertificates)}
				// Keep the connection open and unread: no ticket, no close_notify
				// and no application data.
			}(raw.(*tls.Conn))
		}
	}()
	return peer.Addr().String(), &total, results
}

// TestHelperPython312OptionalClientCertificateRequestMeasuresOwnChain drives
// the shipped helper, JSON decoder and ScanSNI row with the real host openssl
// client against a TLS 1.3 peer that requests but does not require a client
// certificate: the first exchange keeps its own presented chain, ALPN, timings
// and one attempt. A peer that requires a client certificate stays
// non-compatible and is never reported as measured.
func TestHelperPython312OptionalClientCertificateRequestMeasuresOwnChain(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	t.Run("optional client certificate request keeps the deciding exchange", func(t *testing.T) {
		peer, total := startClientAuthPeer(t, short, tls.RequestClientCert)
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.Failure != "" ||
			measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("measurement = %+v, want ok with the deciding exchange's own %d-byte DER", measurement, shortBytes)
		}
		if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
			!measurement.X25519 || measurement.Curve != "X25519" || !measurement.CertValid || measurement.Attempts != 1 ||
			measurement.ConnectMS == nil || measurement.TLSMS == nil {
			t.Fatalf("evidence = %+v, want verified TLS 1.3 h2 X25519 with timings in one deciding exchange", measurement)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured ||
			row.CertChainBytes == nil || *row.CertChainBytes != shortBytes {
			t.Fatalf("row = %+v outcome = %s, want a measured compatible row with the deciding exchange's DER", row, report.Outcome)
		}
	})
	t.Run("optional client certificate request without session tickets keeps the deciding exchange", func(t *testing.T) {
		addr, total, results := startOpenClientAuthPeer(t, short)
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, addr, caFile)
		var peerState clientAuthPeerResult
		select {
		case peerState = <-results:
		case <-time.After(5 * time.Second):
			t.Fatal("fixture: the host client never completed a handshake with the open no-ticket peer")
		}
		if peerState.err != nil || peerState.alpn != "h2" || peerState.peerCerts != 0 {
			t.Fatalf("fixture peer did not accept an h2 handshake with an empty client Certificate: %+v", peerState)
		}
		if measurement.Status != "ok" || measurement.Failure != "" ||
			measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("measurement = %+v, want ok with the deciding exchange's own %d-byte DER", measurement, shortBytes)
		}
		if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
			!measurement.X25519 || measurement.Curve != "X25519" || !measurement.CertValid || measurement.Attempts != 1 ||
			measurement.ConnectMS == nil || measurement.TLSMS == nil {
			t.Fatalf("evidence = %+v, want verified TLS 1.3 h2 X25519 with timings in one deciding exchange", measurement)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the one deciding exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured ||
			row.CertChainBytes == nil || *row.CertChainBytes != shortBytes {
			t.Fatalf("row = %+v outcome = %s, want a measured compatible row with the deciding exchange's DER", row, report.Outcome)
		}
	})
	t.Run("required client certificate failure stays non-compatible", func(t *testing.T) {
		peer, total := startClientAuthPeer(t, short, tls.RequireAndVerifyClientCert)
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
			measurement.CertChainBytes != nil || measurement.Attempts != 2 {
			t.Fatalf("measurement = %+v, want the failed deciding exchange followed by an unmeasured chain", measurement)
		}
		if total.Load() < 1 {
			t.Fatal("fixture: the host client never reached the peer")
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility == CompatibilityCompatible ||
			report.Outcome != OutcomeFailed || report.Outcome == OutcomeMeasured || row.CertChainBytes != nil {
			t.Fatalf("row = %+v outcome = %s, want a non-compatible unmeasured row for a mandatory client certificate", row, report.Outcome)
		}
	})
}

// TestHelperPython312UnsettledOptionalFrameIsRejected keeps the zero-exit
// requirement: a complete valid optional client-certificate first frame from
// a child that never exits is killed at the exchange deadline and contributes
// no negotiation, chain or timing observation.
func TestHelperPython312UnsettledOptionalFrameIsRejected(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, _, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	validEE := opensslH2EncryptedExtensions()
	plainSummary := opensslSummaryFrame(short.Certificate[0], "ALPN protocol: h2", scanFixtureDomain,
		"Peer Temp Key: X25519, 253 bits", "Verify return code: 0 (ok)")
	optionalSummary := insertRequestedSignatureDetails(t, plainSummary,
		"Requested Signature Algorithms: rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519",
		"Shared Requested Signature Algorithms: rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519")
	output := opensslOptionalClientCertTrace(legacyOffer, validEE, []byte{0, 0, 0, 0}) + optionalSummary
	dir := t.TempDir()
	outPath := filepath.Join(dir, "openssl.out")
	if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "openssl")
	// Prints a complete valid frame and then never exits: only a killed child
	// remains when the exchange deadline is reached.
	script := fmt.Sprintf("#!/bin/sh\ncat %q\nexec sleep 30\n", outPath)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_timeout" ||
		measurement.CertChainBytes != nil || measurement.Attempts != 1 {
		t.Fatalf("measurement = %+v, want a killed child's complete frame rejected as bounded tls_timeout", measurement)
	}
	if total.Load() != 0 {
		t.Fatalf("peer saw %d fallback handshakes, want none after the killed CLI exchange", total.Load())
	}
	row, report := python312Row(t, EngineProfileLegacy, measurement)
	if row.Status == "ok" || row.Compatibility == CompatibilityCompatible ||
		report.Outcome == OutcomeMeasured || row.CertChainBytes != nil {
		t.Fatalf("row = %+v outcome = %s, want no measurement from a killed child", row, report.Outcome)
	}
}

// insertRequestedSignatureDetails places the two source-shaped diagnostic
// detail lines in their OpenSSL order inside a summary frame.
func insertRequestedSignatureDetails(t *testing.T, summary string, requested, shared string) string {
	t.Helper()
	const marker = "No client certificate CA names sent\n"
	if strings.Count(summary, marker) != 1 {
		t.Fatal("fixture: summary is missing the client CA names line")
	}
	insert := marker
	if requested != "" {
		insert += requested + "\n"
	}
	if shared != "" {
		insert += shared + "\n"
	}
	return strings.Replace(summary, marker, insert, 1)
}

// TestHelperPython312ClientCertificateEvidenceStaysFenced drives the shipped
// helper, decoder and row over a source-shaped optional client-certificate
// exchange and its malformed, duplicated, misordered, unsolicited and
// contradictory variants: only the correctly ordered empty client Certificate
// response and its summary detail lines are non-evidence, and every variant
// contributes no CLI measurement.
func TestHelperPython312ClientCertificateEvidenceStaysFenced(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	validEE := opensslH2EncryptedExtensions()
	const validGroup = "Peer Temp Key: X25519, 253 bits"
	const okVerify = "Verify return code: 0 (ok)"
	const sigalgRequested = "Requested Signature Algorithms: rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519"
	const sigalgShared = "Shared Requested Signature Algorithms: rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519"
	replaceOnce := func(t *testing.T, source, old, replacement string) string {
		t.Helper()
		mutated := strings.Replace(source, old, replacement, 1)
		if mutated == source {
			t.Fatalf("fixture: %q not found in base output", old)
		}
		return mutated
	}
	plainSummary := opensslSummaryFrame(short.Certificate[0], "ALPN protocol: h2", scanFixtureDomain, validGroup, okVerify)
	optionalSummary := insertRequestedSignatureDetails(t, plainSummary, sigalgRequested, sigalgShared)
	emptyBody := []byte{0, 0, 0, 0}
	validTrace := opensslOptionalClientCertTrace(legacyOffer, validEE, emptyBody)
	validOptional := validTrace + optionalSummary
	requestedBlock := opensslHandshakeMsg("<<<", "CertificateRequest", syntheticCertificateRequest())
	emptyCertBlock := opensslHandshakeMsg(">>>", "Certificate", syntheticTLSHandshake(11, emptyBody))
	serverFinishedHeader := strings.SplitN(opensslHandshakeMsg("<<<", "Finished", syntheticFinished()), "\n", 2)[0]
	withoutCert := replaceOnce(t, validOptional, emptyCertBlock, "")
	rows := []struct {
		name     string
		output   func(*testing.T) string
		stderr   string
		measured bool
	}{
		{
			name:     "valid optional client certificate request measures the first frame",
			output:   func(*testing.T) string { return validOptional },
			measured: true,
		},
		{
			name: "client Certificate without a CertificateRequest stays unproven",
			output: func(*testing.T) string {
				return opensslHandshakeTraceWithClientCert(legacyOffer, validEE, false, emptyBody) + plainSummary
			},
		},
		{
			name: "client Certificate before server Finished stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, withoutCert, serverFinishedHeader, emptyCertBlock+serverFinishedHeader)
			},
		},
		{
			name: "client Certificate after client Finished stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, withoutCert, "---\nCertificate chain", emptyCertBlock+"---\nCertificate chain")
			},
		},
		{
			name: "duplicate client Certificate stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, validOptional, emptyCertBlock, emptyCertBlock+emptyCertBlock)
			},
		},
		{
			name: "non-empty client Certificate stays unproven",
			output: func(*testing.T) string {
				return opensslOptionalClientCertTrace(legacyOffer, validEE, []byte{0, 0, 0, 0, 1}) + optionalSummary
			},
		},
		{
			name: "duplicate CertificateRequest stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, validOptional, requestedBlock, requestedBlock+requestedBlock)
			},
		},
		{
			name: "client Finished without the requested client Certificate stays unproven",
			output: func(*testing.T) string {
				return opensslOptionalClientCertTrace(legacyOffer, validEE, nil) + optionalSummary
			},
		},
		{
			name: "requested signature details without a traced CertificateRequest stay unproven",
			output: func(*testing.T) string {
				return opensslHandshakeTrace(legacyOffer, validEE) + optionalSummary
			},
		},
		{
			name: "traced CertificateRequest without the requested signature detail stays unproven",
			output: func(*testing.T) string {
				return validTrace + plainSummary
			},
		},
		{
			name: "shared requested signature detail before the requested detail stays unproven",
			output: func(t *testing.T) string {
				return strings.Replace(validOptional, sigalgRequested+"\n"+sigalgShared+"\n", sigalgShared+"\n"+sigalgRequested+"\n", 1)
			},
		},
		{
			name: "shared requested signature detail without the requested detail stays unproven",
			output: func(t *testing.T) string {
				return strings.Replace(validOptional, sigalgRequested+"\n", "", 1)
			},
		},
		{
			name: "duplicate requested signature detail stays unproven",
			output: func(t *testing.T) string {
				return strings.Replace(validOptional, sigalgRequested+"\n", sigalgRequested+"\n"+sigalgRequested+"\n", 1)
			},
		},
		{
			name: "requested signature detail after the peer digest stays unproven",
			output: func(t *testing.T) string {
				moved := strings.Replace(validOptional, sigalgRequested+"\n"+sigalgShared+"\n", "", 1)
				return replaceOnce(t, moved, "Peer signing digest: SHA256\n", "Peer signing digest: SHA256\n"+sigalgRequested+"\n"+sigalgShared+"\n")
			},
		},
		{
			name: "empty requested signature detail value stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, validOptional, sigalgRequested, "Requested Signature Algorithms: ")
			},
		},
		{
			name: "malformed requested signature detail line stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, validOptional, sigalgRequested, "Requested Signature Algorithms:rs256")
			},
		},
		{
			name: "requested signature details only after the frame stay unproven",
			output: func(t *testing.T) string {
				withoutDetails := insertRequestedSignatureDetails(t, plainSummary, "", "")
				return validTrace + withoutDetails + sigalgRequested + "\n" + sigalgShared + "\n"
			},
		},
		{
			name: "optional request with disagreeing wire ALPN stays unproven",
			output: func(*testing.T) string {
				wire := syntheticEncryptedExtensions(syntheticTLSExtension(16, syntheticALPNProtocols("http/1.1")))
				return opensslOptionalClientCertTrace(legacyOffer, wire, emptyBody) + optionalSummary
			},
		},
		{
			name: "server fatal alert after the first frame stays unproven",
			output: func(*testing.T) string {
				return validOptional + opensslMsgBlock("<<< TLS 1.3, Alert [length 0002], fatal certificate_required", []byte{0x02, 0x74})
			},
		},
		{
			name: "server warning alert after the first frame stays measured",
			output: func(*testing.T) string {
				return validOptional + opensslMsgBlock("<<< TLS 1.3, Alert [length 0002], warning close_notify", []byte{0x01, 0x00})
			},
			measured: true,
		},
		{
			name: "valid optional first frame with post-fence conflict stays measured",
			output: func(*testing.T) string {
				return validOptional + "ALPN protocol: http/1.1\n---\nCertificate chain\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
			},
			stderr:   "Verify return code: 20 (unable to get local issuer certificate)\n",
			measured: true,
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
			measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			if tc.measured {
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
			} else {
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
