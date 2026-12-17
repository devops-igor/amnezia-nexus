package scanner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// python312StackPrefix hides the Python 3.13 SSLSocket.get_unverified_chain
// API from the host interpreter, so the shipped helper exercises its Python
// below 3.13 deciding-exchange path against a real loopback TLS peer.
const python312StackPrefix = `import ssl as _ssl
if hasattr(_ssl.SSLSocket, "get_unverified_chain"):
    delattr(_ssl.SSLSocket, "get_unverified_chain")
`

// python312NoOpensslPrefix is the Python below 3.13 host shape without the
// host openssl client: no chain API and no client on PATH.
const python312NoOpensslPrefix = python312StackPrefix + `import shutil as _shutil
_shutil.which = lambda name: None
`

func requireHostOpenssl(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("fixture prerequisite: host openssl client is required to exercise the Python < 3.13 deciding exchange: %v", err)
	}
	return path
}

// hostOpensslSupportsHybrid reports whether the host openssl client can offer
// the modern_pq hybrid group (OpenSSL 3.5+). Older clients fail closed.
func hostOpensslSupportsHybrid(t *testing.T) bool {
	t.Helper()
	realOpenssl := requireHostOpenssl(t)
	out, err := exec.Command(realOpenssl, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("read openssl version: %v (%s)", err, out)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		t.Fatalf("unexpected openssl version output %q", out)
	}
	var major, minor int
	if _, err := fmt.Sscanf(fields[1], "%d.%d", &major, &minor); err != nil {
		t.Fatalf("parse openssl version %q: %v", fields[1], err)
	}
	return major > 3 || (major == 3 && minor >= 5)
}

func requireHostHybridOpenssl(t *testing.T) string {
	t.Helper()
	realOpenssl := requireHostOpenssl(t)
	if !hostOpensslSupportsHybrid(t) {
		t.Fatalf("fixture prerequisite: host openssl %s cannot offer the modern_pq hybrid group", realOpenssl)
	}
	return realOpenssl
}

func runMeasureHelper(t *testing.T, prefix, address, port, profile, caFile string, admitted netip.Addr, extraEnv ...string) AddressMeasurement {
	t.Helper()
	args := []string{"measure", scanFixtureDomain, address, port, profile, "3000"}
	env := append([]string{"SSL_CERT_FILE=" + caFile}, extraEnv...)
	raw, code := runDeploymentScriptSource(t, prefix+deploymentProbeSource, args, env, "")
	if code != 0 {
		t.Fatalf("helper %s exit=%d stdout=%q", profile, code, raw)
	}
	measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), admitted)
	if err != nil {
		t.Fatalf("parse helper reply: %v (%s)", err, raw)
	}
	return measurement
}

func scriptPeerAddress(t *testing.T, peerAddr string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(peerAddr)
	if err != nil {
		t.Fatalf("split peer listener address %q: %v", peerAddr, err)
	}
	return host, port
}

func measurePeer(t *testing.T, prefix, profile, peerAddr, caFile string, extraEnv ...string) AddressMeasurement {
	t.Helper()
	host, port := scriptPeerAddress(t, peerAddr)
	return runMeasureHelper(t, prefix, host, port, profile, caFile, scanFixtureAddress, extraEnv...)
}

func python312Row(t *testing.T, profile string, measurement AddressMeasurement) (ScanResult, *ScanReport) {
	t.Helper()
	options := stubScanOptions(t, &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
			return measurement, nil
		},
	}, scanFixtureDomain)
	options.EngineProfile = profile
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	return report.Results[0], report
}

func requireInconclusiveRow(t *testing.T, profile string, measurement AddressMeasurement) ScanResult {
	t.Helper()
	if measurement.CertChainBytes != nil {
		t.Fatalf("measurement = %+v, want no chain size attributed", measurement)
	}
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" {
		t.Fatalf("measurement = %+v, want tls_failed/tls_unavailable", measurement)
	}
	if !strings.Contains(measurement.Reason, "certificate chain") {
		t.Fatalf("reason = %q, want the unmeasured certificate chain named", measurement.Reason)
	}
	row, report := python312Row(t, profile, measurement)
	if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability ||
		row.Compatibility.Rejected() || row.Compatibility == CompatibilityCompatible {
		t.Fatalf("row = %+v, want inconclusive unknown capability (never compatible or rejected)", row)
	}
	if report.Outcome == OutcomeMeasured || report.Outcome == OutcomeNoCompatibleTarget {
		t.Fatalf("outcome = %s, want an incomplete scan rather than a compatibility verdict", report.Outcome)
	}
	if row.EngineProfile != profile {
		t.Fatalf("row engine_profile = %q, want %q", row.EngineProfile, profile)
	}
	return row
}

// generateDifferingChainCerts issues two valid server certificates for domain
// from one CA: a short leaf and a padded leaf larger than the modern_pq
// mirrored-handshake budget, so a peer can present different chains to
// different exchanges under the same trust store and hostname.
func generateDifferingChainCerts(t *testing.T, domain string) (short, large tls.Certificate, caFile string, shortBytes, largeBytes int) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Differing Chain CA"},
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
	issue := func(serial int64, names []string) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		leafBytes, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: domain},
			DNSNames:              names,
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		return tls.Certificate{Certificate: [][]byte{leafBytes}, PrivateKey: key}
	}
	short = issue(2, []string{domain})
	names := []string{domain}
	for index := 0; index < 700; index++ {
		names = append(names, fmt.Sprintf("padding-host-%03d.example.test", index))
	}
	large = issue(3, names)
	shortBytes = len(short.Certificate[0])
	largeBytes = len(large.Certificate[0])
	if shortBytes >= legacyMaxChainBytes || largeBytes <= modernPQMaxChainBytes {
		t.Fatalf("fixture chains = short %d, large %d; want short < %d and large > %d", shortBytes, largeBytes, legacyMaxChainBytes, modernPQMaxChainBytes)
	}
	return short, large, writeTestCAFile(t, caBytes), shortBytes, largeBytes
}

func startSequencePeer(t *testing.T, selectCert func(handshake int, hybrid bool) tls.Certificate) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var total, hybridCount atomic.Int32
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			hybrid := helloOffersHybridGroup(hello)
			handshake := int(total.Add(1))
			if hybrid {
				hybridCount.Add(1)
			}
			selected := selectCert(handshake, hybrid)
			return &selected, nil
		},
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, &total, &hybridCount
}

// writeOpensslWrapper puts an openssl executable on PATH that records the
// helper's argv and then execs the real client, optionally replacing the
// effective -groups offer to model a host client with a different policy.
func writeOpensslWrapper(t *testing.T, realOpenssl, groupsOverride string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "openssl.argv")
	wrapper := filepath.Join(dir, "openssl")
	groupsLine := "groups = None"
	if groupsOverride != "" {
		groupsLine = fmt.Sprintf("groups = %q", groupsOverride)
	}
	script := fmt.Sprintf("#!/usr/bin/env python3\nimport os, sys\nargv = sys.argv[1:]\nopen(%q, \"w\").write(\"\\n\".join(argv) + \"\\n\")\n%s\nif groups is not None:\n    for i, a in enumerate(argv):\n        if a == \"-groups\" and i + 1 < len(argv):\n            argv[i + 1] = groups\nos.execv(%q, [%q] + argv)\n", argvFile, groupsLine, realOpenssl, realOpenssl)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, argvFile
}

func wrapperPathEnv(dir string) string {
	return "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

func readRecordedArgv(t *testing.T, argvFile string) []string {
	t.Helper()
	raw, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read recorded openssl argv: %v", err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func appendUint16(dst []byte, value int) []byte {
	return append(dst, byte(value>>8), byte(value))
}

// syntheticClientHello builds a TLS ClientHello handshake message (type 1)
// with the given offer fields, so a stub host-client output can be checked for
// complete offer proof independently of any live peer.
func syntheticClientHello(domain string, groups []uint16, alpn []string, versions []uint16) []byte {
	extensions := func(kind int, body []byte) []byte {
		return append(appendUint16(appendUint16(nil, kind), len(body)), body...)
	}
	host := []byte(domain)
	sni := appendUint16(nil, 1+2+len(host))
	sni = append(sni, 0)
	sni = appendUint16(sni, len(host))
	sni = append(sni, host...)
	groupBody := appendUint16(nil, 2*len(groups))
	for _, group := range groups {
		groupBody = appendUint16(groupBody, int(group))
	}
	var alpnBody []byte
	entries := []byte{}
	for _, protocol := range alpn {
		entries = append(entries, byte(len(protocol)))
		entries = append(entries, protocol...)
	}
	alpnBody = appendUint16(alpnBody, len(entries))
	alpnBody = append(alpnBody, entries...)
	versionBody := []byte{byte(2 * len(versions))}
	for _, version := range versions {
		versionBody = appendUint16(versionBody, int(version))
	}
	ext := []byte{}
	ext = append(ext, extensions(0, sni)...)
	ext = append(ext, extensions(10, groupBody)...)
	ext = append(ext, extensions(16, alpnBody)...)
	ext = append(ext, extensions(43, versionBody)...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = appendUint16(body, 2)
	body = append(body, 0x13, 0x01)
	body = append(body, 0, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	total := 4 + len(body)
	message := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	message = append(message, body...)
	if len(message) != total {
		panic("synthetic ClientHello length mismatch")
	}
	return message
}

func hexBlockDump(data []byte) string {
	var out strings.Builder
	for offset := 0; offset < len(data); offset += 16 {
		end := offset + 16
		if end > len(data) {
			end = len(data)
		}
		tokens := make([]string, 0, end-offset)
		for _, value := range data[offset:end] {
			tokens = append(tokens, fmt.Sprintf("%02x", value))
		}
		out.WriteString("    " + strings.Join(tokens, " ") + "\n")
	}
	return out.String()
}

// syntheticTLSHandshake wraps one handshake body in its 4-byte header.
func syntheticTLSHandshake(msgType byte, body []byte) []byte {
	message := []byte{msgType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(message, body...)
}

// syntheticTLSExtension renders one TLS extension with its 4-byte header.
func syntheticTLSExtension(kind int, data []byte) []byte {
	extension := appendUint16(nil, kind)
	extension = appendUint16(extension, len(data))
	return append(extension, data...)
}

// syntheticALPNProtocols renders an ALPN protocol_name_list body.
func syntheticALPNProtocols(protocols ...string) []byte {
	entries := []byte{}
	for _, protocol := range protocols {
		entries = append(entries, byte(len(protocol)))
		entries = append(entries, protocol...)
	}
	data := appendUint16(nil, len(entries))
	return append(data, entries...)
}

// syntheticServerHello builds a TLS 1.3 ServerHello with the supplied random
// (the distinguished HelloRetryRequest random selects the HRR shape).
func syntheticServerHello(random []byte) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0)
	body = append(body, 0x13, 0x01)
	body = append(body, 0)
	extensions := syntheticTLSExtension(43, []byte{0x03, 0x04})
	body = appendUint16(body, len(extensions))
	body = append(body, extensions...)
	return syntheticTLSHandshake(2, body)
}

// syntheticEncryptedExtensions builds a TLS 1.3 EncryptedExtensions message
// carrying exactly the supplied extensions.
func syntheticEncryptedExtensions(extensions ...[]byte) []byte {
	var joined []byte
	for _, extension := range extensions {
		joined = append(joined, extension...)
	}
	body := appendUint16(nil, len(joined))
	body = append(body, joined...)
	return syntheticTLSHandshake(8, body)
}

// syntheticFinished builds a Finished handshake message with 32 bytes of
// deterministic verify data.
func syntheticFinished() []byte {
	return syntheticTLSHandshake(20, bytes.Repeat([]byte{0xa5}, 32))
}

// opensslMsgBlock renders one -msg block with its length-exact hex dump.
func opensslMsgBlock(header string, payload []byte) string {
	return header + "\n" + hexBlockDump(payload)
}

// syntheticCertificateRequest builds a TLS 1.3 CertificateRequest carrying a
// signature_algorithms extension, the shape a server sends when it solicits an
// optional client certificate.
func syntheticCertificateRequest() []byte {
	return syntheticTLSHandshake(13, []byte{0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04})
}

// opensslHandshakeMsg renders one direction-tagged Handshake -msg block.
func opensslHandshakeMsg(direction, detail string, message []byte) string {
	return opensslMsgBlock(fmt.Sprintf("%s TLS 1.3, Handshake [length %04x], %s", direction, len(message), detail), message)
}

// opensslHandshakeTrace renders a complete ordered TLS 1.3 -msg trace for one
// connection: the optional outgoing ClientHello, the server ServerHello and
// EncryptedExtensions, then the server and client Finished messages, with the
// record wrappers a real OpenSSL client prints around them.
func opensslHandshakeTrace(clientHello []byte, encryptedExtensions []byte) string {
	return opensslHandshakeTraceWithClientCert(clientHello, encryptedExtensions, false, nil)
}

// opensslOptionalClientCertTrace renders the same trace for a server that sent
// a CertificateRequest and a client that answered with the supplied client
// Certificate body (nil omits the client Certificate message).
func opensslOptionalClientCertTrace(clientHello []byte, encryptedExtensions []byte, clientCertBody []byte) string {
	return opensslHandshakeTraceWithClientCert(clientHello, encryptedExtensions, true, clientCertBody)
}

func opensslHandshakeTraceWithClientCert(clientHello []byte, encryptedExtensions []byte, requestClientCert bool, clientCertBody []byte) string {
	var out strings.Builder
	out.WriteString("CONNECTED(00000003)\n")
	if clientHello != nil {
		out.WriteString(opensslMsgBlock(">>> TLS 1.0, RecordHeader [length 0005]", []byte{0x16, 0x03, 0x01, 0x00, 0xf1}))
		out.WriteString(opensslHandshakeMsg(">>>", "ClientHello", clientHello))
	}
	serverHello := syntheticServerHello(bytes.Repeat([]byte{0x5a}, 32))
	out.WriteString(opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x16, 0x03, 0x03, 0x00, 0x7a}))
	out.WriteString(opensslHandshakeMsg("<<<", "ServerHello", serverHello))
	out.WriteString(opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x14, 0x03, 0x03, 0x00, 0x01}))
	out.WriteString(opensslMsgBlock("<<< TLS 1.3, ChangeCipherSpec [length 0001]", []byte{0x01}))
	out.WriteString(opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x20}))
	out.WriteString(opensslMsgBlock("<<< TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
	out.WriteString(opensslHandshakeMsg("<<<", "EncryptedExtensions", encryptedExtensions))
	if requestClientCert {
		out.WriteString(opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x60}))
		out.WriteString(opensslMsgBlock("<<< TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
		out.WriteString(opensslHandshakeMsg("<<<", "CertificateRequest", syntheticCertificateRequest()))
	}
	finished := syntheticFinished()
	out.WriteString(opensslMsgBlock("<<< TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x60}))
	out.WriteString(opensslMsgBlock("<<< TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
	out.WriteString(opensslHandshakeMsg("<<<", "Finished", finished))
	out.WriteString(opensslMsgBlock(">>> TLS 1.2, RecordHeader [length 0005]", []byte{0x14, 0x03, 0x03, 0x00, 0x01}))
	out.WriteString(opensslMsgBlock(">>> TLS 1.3, ChangeCipherSpec [length 0001]", []byte{0x01}))
	out.WriteString(opensslMsgBlock(">>> TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x45}))
	out.WriteString(opensslMsgBlock(">>> TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
	if clientCertBody != nil {
		out.WriteString(opensslMsgBlock(">>> TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x30}))
		out.WriteString(opensslMsgBlock(">>> TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
		out.WriteString(opensslHandshakeMsg(">>>", "Certificate", syntheticTLSHandshake(11, clientCertBody)))
	}
	out.WriteString(opensslMsgBlock(">>> TLS 1.2, RecordHeader [length 0005]", []byte{0x17, 0x03, 0x03, 0x00, 0x45}))
	out.WriteString(opensslMsgBlock(">>> TLS 1.3, InnerContent [length 0001]", []byte{0x16}))
	out.WriteString(opensslHandshakeMsg(">>>", "Finished", finished))
	return out.String()
}

// opensslSummaryFrame renders one ordered OpenSSL 3.x summary frame. alpnLine
// is written verbatim where the single ALPN outcome line belongs (empty omits
// it); an empty peername omits the Verified peername line.
func opensslSummaryFrame(certDER []byte, alpnLine, peername, groupLine, verifyLine string) string {
	var out strings.Builder
	out.WriteString("---\nCertificate chain\n")
	out.WriteString(" 0 s:CN=fixture.test\n   i:CN=fixture.test\n")
	out.WriteString("   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256\n")
	out.WriteString("   v:NotBefore: Jan 1 00:00:00 2026 GMT; NotAfter: Jan 2 00:00:00 2026 GMT\n")
	out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	out.WriteString("---\nServer certificate\nsubject=CN=fixture.test\nissuer=CN=fixture.test\n---\n")
	out.WriteString("No client certificate CA names sent\nPeer signing digest: SHA256\nPeer signature type: ecdsa_secp256r1_sha256\n")
	if groupLine != "" {
		out.WriteString(groupLine + "\n")
	}
	out.WriteString("---\nSSL handshake has read 672 bytes and written 365 bytes\nVerification: OK\n")
	if peername != "" {
		out.WriteString("Verified peername: " + peername + "\n")
	}
	out.WriteString("---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\nServer public key is 256 bit\n")
	out.WriteString("This TLS version forbids renegotiation.\nCompression: NONE\nExpansion: NONE\n")
	if alpnLine != "" {
		out.WriteString(alpnLine + "\n")
	}
	out.WriteString("Early data was not sent\n")
	out.WriteString(verifyLine + "\n---\n")
	return out.String()
}

// opensslH2EncryptedExtensions is a complete valid EncryptedExtensions whose
// single ALPN extension selects h2.
func opensslH2EncryptedExtensions() []byte {
	return syntheticEncryptedExtensions(syntheticTLSExtension(16, syntheticALPNProtocols("h2")))
}

// TestHelperPython312LegacyDecidingExchangeMeasuresOwnChain drives the
// shipped helper with the chain API hidden: the host openssl client performs
// the single legacy deciding exchange, its exact argv is pinned, and its own
// presented chain, negotiation evidence, timing and single-attempt count
// reach a compatible and selectable row.
func TestHelperPython312LegacyDecidingExchangeMeasuresOwnChain(t *testing.T) {
	realOpenssl := requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	wrapperDir, argvFile := writeOpensslWrapper(t, realOpenssl, "")
	measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(wrapperDir))
	if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
		t.Fatalf("measurement = %+v, want ok with its own %d-byte presented chain", measurement, shortBytes)
	}
	if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
		measurement.Curve != "X25519" || !measurement.X25519 || !measurement.CertValid || measurement.Attempts != 1 {
		t.Fatalf("measurement evidence = %+v, want TLS 1.3 h2 X25519 verified in one deciding exchange", measurement)
	}
	if measurement.ConnectMS == nil || measurement.TLSMS == nil || *measurement.ConnectMS < 0 || *measurement.TLSMS < 0 {
		t.Fatalf("timing = connect %v tls %v, want both observed from the deciding exchange", measurement.ConnectMS, measurement.TLSMS)
	}
	wantArgv := []string{"s_client", "-msg", "-connect", host + ":" + port, "-servername", scanFixtureDomain,
		"-verify_hostname", scanFixtureDomain, "-verify_return_error", "-showcerts", "-nameopt", "RFC2253",
		"-alpn", "h2,http/1.1", "-tls1_3", "-groups", "X25519"}
	if got := strings.Join(readRecordedArgv(t, argvFile), " "); got != strings.Join(wantArgv, " ") {
		t.Fatalf("openssl argv = %q, want %q", got, strings.Join(wantArgv, " "))
	}
	if total.Load() != 1 {
		t.Fatalf("peer saw %d handshakes, want exactly the one deciding exchange", total.Load())
	}
	row, report := python312Row(t, EngineProfileLegacy, measurement)
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
		t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
	}
}

// TestHelperPython312ModernDecidingExchangeMeasuresOwnChain covers the
// modern_pq single deciding exchange: the peer sees the hybrid-offering
// ClientHello, the same exchange presents the measured chain, and the row is
// compatible with the allowed unobserved-group descriptor.
func TestHelperPython312ModernDecidingExchangeMeasuresOwnChain(t *testing.T) {
	realOpenssl := requireHostHybridOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	peer, total, hybridCount := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	wrapperDir, argvFile := writeOpensslWrapper(t, realOpenssl, "")
	measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile, wrapperPathEnv(wrapperDir))
	if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
		t.Fatalf("measurement = %+v, want ok with its own %d-byte presented chain", measurement, shortBytes)
	}
	if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || !measurement.GroupUnobserved ||
		measurement.Curve != "" || measurement.X25519 || measurement.Attempts != 1 {
		t.Fatalf("measurement evidence = %+v, want TLS 1.3 h2 with the allowed unobserved group descriptor", measurement)
	}
	wantArgv := []string{"s_client", "-msg", "-connect", host + ":" + port, "-servername", scanFixtureDomain,
		"-verify_hostname", scanFixtureDomain, "-verify_return_error", "-showcerts", "-nameopt", "RFC2253",
		"-alpn", "h2,http/1.1", "-tls1_3", "-groups", "X25519MLKEM768:X25519"}
	if got := strings.Join(readRecordedArgv(t, argvFile), " "); got != strings.Join(wantArgv, " ") {
		t.Fatalf("openssl argv = %q, want %q", got, strings.Join(wantArgv, " "))
	}
	if total.Load() != 1 || hybridCount.Load() != 1 {
		t.Fatalf("peer saw %d handshakes (%d hybrid offers), want one hybrid-offering deciding exchange", total.Load(), hybridCount.Load())
	}
	row, report := python312Row(t, EngineProfileModernPQ, measurement)
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
		t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
	}
}

// TestHelperPython312DifferingChainDecidesFromOwnExchange proves chain length
// stays attributable to the deciding exchange in both directions: a long
// deciding chain is rejected and cannot be rescued by a later short chain,
// while a short deciding chain stays compatible even when a later exchange
// would present an over-budget chain. The peer asserts exactly one handshake,
// so no second exchange's chain can be promoted into the observation.
func TestHelperPython312DifferingChainDecidesFromOwnExchange(t *testing.T) {
	requireHostOpenssl(t)
	short, large, caFile, shortBytes, largeBytes := generateDifferingChainCerts(t, scanFixtureDomain)
	t.Run("over-budget deciding chain is rejected without a second exchange", func(t *testing.T) {
		peer, total, _ := startSequencePeer(t, func(handshake int, _ bool) tls.Certificate {
			if handshake == 1 {
				return large
			}
			return short
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != largeBytes {
			t.Fatalf("measurement = %+v, want ok with its own %d-byte deciding chain", measurement, largeBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the deciding exchange (later short chain must not be measured)", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Compatibility != CompatibilityProtocolIncompatible || !row.Compatibility.Rejected() ||
			!strings.Contains(row.Reason, "exceeds") || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want the over-budget deciding chain conclusively rejected", row, report.Outcome)
		}
	})
	t.Run("short deciding chain stays compatible despite a later over-budget chain", func(t *testing.T) {
		peer, total, _ := startSequencePeer(t, func(handshake int, _ bool) tls.Certificate {
			if handshake == 1 {
				return short
			}
			return large
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("measurement = %+v, want ok with its own %d-byte deciding chain", measurement, shortBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the deciding exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileLegacy, measurement)
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
		}
	})
}

// TestHelperPython312ModernDifferingChainDecidesFromOwnExchange proves the
// same attribution for modern_pq, including the old failure mode where the
// deciding hybrid exchange saw an over-budget chain and a later classical
// exchange saw a short one.
func TestHelperPython312ModernDifferingChainDecidesFromOwnExchange(t *testing.T) {
	requireHostHybridOpenssl(t)
	short, large, caFile, shortBytes, largeBytes := generateDifferingChainCerts(t, scanFixtureDomain)
	t.Run("over-budget deciding hybrid exchange is rejected", func(t *testing.T) {
		var hybrids atomic.Int32
		peer, total, hybridCount := startSequencePeer(t, func(_ int, hybrid bool) tls.Certificate {
			if hybrid && hybrids.Add(1) == 1 {
				return large
			}
			return short
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != largeBytes {
			t.Fatalf("measurement = %+v, want ok with its own %d-byte deciding chain", measurement, largeBytes)
		}
		if total.Load() != 1 || hybridCount.Load() != 1 {
			t.Fatalf("peer saw %d handshakes (%d hybrid offers), want only the one deciding exchange", total.Load(), hybridCount.Load())
		}
		row, report := python312Row(t, EngineProfileModernPQ, measurement)
		if row.Compatibility != CompatibilityProtocolIncompatible || !row.Compatibility.Rejected() ||
			!strings.Contains(row.Reason, "exceeds") || report.Outcome == OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want the over-budget deciding chain conclusively rejected", row, report.Outcome)
		}
	})
	t.Run("short deciding hybrid exchange stays compatible", func(t *testing.T) {
		var hybrids atomic.Int32
		peer, total, _ := startSequencePeer(t, func(_ int, hybrid bool) tls.Certificate {
			if hybrid && hybrids.Add(1) == 1 {
				return short
			}
			return large
		})
		measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
		if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != shortBytes {
			t.Fatalf("measurement = %+v, want ok with its own %d-byte deciding chain", measurement, shortBytes)
		}
		if total.Load() != 1 {
			t.Fatalf("peer saw %d handshakes, want only the deciding exchange", total.Load())
		}
		row, report := python312Row(t, EngineProfileModernPQ, measurement)
		if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
			t.Fatalf("row = %+v outcome = %s, want a measured compatible row", row, report.Outcome)
		}
	})
}

// TestHelperPython312DifferingOfferIsRejected models a host client whose
// effective ClientHello offer differs from the profile shape: TLS 1.3, ALPN
// h2, verification and a chain all succeed, but the offered groups do not
// match, so the exchange supplies no measurement and the row stays
// inconclusive even when the deciding Python exchange later sees a chain.
func TestHelperPython312DifferingOfferIsRejected(t *testing.T) {
	realOpenssl := requireHostOpenssl(t)
	short, large, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	t.Run("legacy client offering an extra group", func(t *testing.T) {
		peer, total, _ := startSequencePeer(t, func(handshake int, _ bool) tls.Certificate {
			if handshake == 1 {
				return short
			}
			return large
		})
		wrapperDir, argvFile := writeOpensslWrapper(t, realOpenssl, "X25519:prime256v1")
		measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(wrapperDir))
		recorded := strings.Join(readRecordedArgv(t, argvFile), " ")
		if !strings.Contains(recorded, "-groups X25519") || !strings.Contains(recorded, "-msg") {
			t.Fatalf("recorded argv = %q, want the helper's requested -msg and -groups X25519", recorded)
		}
		if total.Load() != 2 {
			t.Fatalf("peer saw %d handshakes, want the rejected host-client exchange plus the deciding Python exchange", total.Load())
		}
		if measurement.NegotiationMeasured && measurement.CertChainBytes != nil && *measurement.CertChainBytes == shortBytes {
			t.Fatalf("measurement = %+v, want no chain from the differing-offer client", measurement)
		}
		requireInconclusiveRow(t, EngineProfileLegacy, measurement)
	})
	t.Run("modern_pq client offering only the classical group", func(t *testing.T) {
		peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
		wrapperDir, argvFile := writeOpensslWrapper(t, realOpenssl, "X25519")
		measurement := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile, wrapperPathEnv(wrapperDir))
		recorded := strings.Join(readRecordedArgv(t, argvFile), " ")
		if !strings.Contains(recorded, "-groups X25519MLKEM768:X25519") || !strings.Contains(recorded, "-msg") {
			t.Fatalf("recorded argv = %q, want the helper's requested hybrid offer and -msg", recorded)
		}
		if total.Load() < 1 {
			t.Fatal("fixture: the host client never reached the peer")
		}
		requireInconclusiveRow(t, EngineProfileModernPQ, measurement)
	})
}

// TestHelperPython312TextWithoutOfferProofIsRejected proves TLS 1.3 / ALPN /
// verification summary text alone does not prove the effective offer: only a
// complete host-client exchange whose own ClientHello offer matches the
// profile, whose verification pinned hostname and return code, and whose exit
// code is zero contributes a chain measurement. Any gap leaves the row
// inconclusive.
func TestHelperPython312TextWithoutOfferProofIsRejected(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	peer, _, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	hybridOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x11ec, 0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	otherName := syntheticClientHello("other.example.test", []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	noH2 := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"http/1.1"}, []uint16{0x0304})
	noTLS13 := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0303})
	const validGroup = "Peer Temp Key: X25519, 253 bits"
	const okVerify = "Verify return code: 0 (ok)"
	cases := []struct {
		name     string
		profile  string
		offer    []byte
		peername string
		group    string
		verify   string
		exitCode int
	}{
		{name: "verified summary without a ClientHello offer", profile: EngineProfileLegacy, offer: nil, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "missing verified peername", profile: EngineProfileLegacy, offer: legacyOffer, peername: "", group: validGroup, verify: okVerify},
		{name: "nonzero verification code", profile: EngineProfileLegacy, offer: legacyOffer, peername: scanFixtureDomain, group: validGroup, verify: "Verify return code: 20 (unable to get local issuer certificate)"},
		{name: "nonzero exit with a complete offer", profile: EngineProfileLegacy, offer: legacyOffer, peername: scanFixtureDomain, group: validGroup, verify: okVerify, exitCode: 1},
		{name: "legacy deciding exchange offering the hybrid group", profile: EngineProfileLegacy, offer: hybridOffer, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "modern_pq deciding exchange offering only the classical group", profile: EngineProfileModernPQ, offer: legacyOffer, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "offer naming another server", profile: EngineProfileLegacy, offer: otherName, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "offer without h2", profile: EngineProfileLegacy, offer: noH2, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "offer without TLS 1.3", profile: EngineProfileLegacy, offer: noTLS13, peername: scanFixtureDomain, group: validGroup, verify: okVerify},
		{name: "legacy exchange naming another negotiated group", profile: EngineProfileLegacy, offer: legacyOffer, peername: scanFixtureDomain, group: "Peer Temp Key: P-256, 128 bits", verify: okVerify},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "openssl.out")
			output := opensslHandshakeTrace(tc.offer, opensslH2EncryptedExtensions()) +
				opensslSummaryFrame(short.Certificate[0], "ALPN protocol: h2", tc.peername, tc.group, tc.verify)
			if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
				t.Fatal(err)
			}
			argvFile := filepath.Join(dir, "openssl.argv")
			wrapper := filepath.Join(dir, "openssl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\nexit %d\n", argvFile, outPath, tc.exitCode)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			measurement := measurePeer(t, python312StackPrefix, tc.profile, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			if got := strings.Join(readRecordedArgv(t, argvFile), " "); !strings.Contains(got, "-msg") || !strings.Contains(got, "-groups") {
				t.Fatalf("recorded argv = %q, want the single deciding exchange arguments", got)
			}
			if measurement.CertChainBytes != nil && *measurement.CertChainBytes == shortBytes {
				t.Fatalf("measurement = %+v, want the unproven %d-byte summary chain rejected", measurement, shortBytes)
			}
			requireInconclusiveRow(t, tc.profile, measurement)
		})
	}
}

// TestHelperPython312MissingMechanismStaysInconclusive keeps the fail-closed
// host shape: no chain API and no openssl client on PATH leaves the chain
// unmeasured, the completed Python negotiation retained, and the row
// inconclusive for both profiles.
func TestHelperPython312MissingMechanismStaysInconclusive(t *testing.T) {
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			measurement := runMeasureHelper(t, python312NoOpensslPrefix, host, port, profile, caFile, scanFixtureAddress)
			if measurement.CertChainBytes != nil {
				t.Fatalf("measurement = %+v, want no chain size without the client", measurement)
			}
			if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
				!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 {
				t.Fatalf("measurement = %+v, want inconclusive tls_unavailable with the completed negotiation recorded", measurement)
			}
			if profile == EngineProfileModernPQ && !measurement.GroupUnobserved {
				t.Fatalf("modern_pq measurement = %+v, want the allowed unobserved group descriptor", measurement)
			}
			requireInconclusiveRow(t, profile, measurement)
		})
	}
}

// TestHelperPython312ClientExchangeTimeoutStaysBounded keeps the host-client
// deciding exchange inside the helper deadline: a silent TLS peer is killed
// at the budget, the reply is a bounded tls_timeout transport observation with
// no chain or negotiation claim, and no compatibility verdict is produced.
func TestHelperPython312ClientExchangeTimeoutStaysBounded(t *testing.T) {
	requireHostOpenssl(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent peer: %v", err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			conn.Close()
		}
	})
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	raw, code := runDeploymentScriptSource(t, python312StackPrefix+deploymentProbeSource,
		[]string{"measure", scanFixtureDomain, host, port, EngineProfileLegacy, "700"}, nil, "")
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("helper exit=%d stdout=%q", code, raw)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("silent-peer deciding exchange took %s, want it bounded near the 700 ms budget", elapsed)
	}
	measurement, err := parseMeasureReply([]byte(strings.TrimSpace(raw)), scanFixtureAddress)
	if err != nil {
		t.Fatalf("parse helper reply: %v (%s)", err, raw)
	}
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_timeout" ||
		measurement.CertChainBytes != nil || measurement.NegotiationMeasured ||
		measurement.ConnectMS == nil || measurement.TLSMS != nil || measurement.TLS13 || measurement.ALPNH2 {
		t.Fatalf("measurement = %+v, want a bounded tls_timeout transport observation without chain or negotiation", measurement)
	}
	class := deriveCompatibility(EngineProfileLegacy, measurement.Status, []AddressMeasurement{measurement})
	if class != CompatibilityTransportFailure || class == CompatibilityCompatible {
		t.Fatalf("class = %q, want transport failure (never compatible)", class)
	}
	row, _ := python312Row(t, EngineProfileLegacy, measurement)
	if row.Status == "ok" || row.Compatibility == CompatibilityCompatible || row.CertChainBytes != nil {
		t.Fatalf("row = %+v, want a non-compatible row without a chain", row)
	}
}

// TestHelperPython312OverLimitChainKeepsBudgetPerProfile runs the deciding
// host-client exchange against a leaf between the two profile budgets:
// legacy rejects the measured over-budget chain conclusively, while a
// hybrid-capable host client measures it for modern_pq.
func TestHelperPython312OverLimitChainKeepsBudgetPerProfile(t *testing.T) {
	requireHostOpenssl(t)
	peer, caFile := startLargeChainPeer(t, scanFixtureDomain)
	presented := len(peer.TLS.Certificates[0].Certificate[0])
	if presented <= legacyMaxChainBytes || presented >= modernPQMaxChainBytes {
		t.Fatalf("fixture presented leaf = %d bytes, want strictly between %d and %d", presented, legacyMaxChainBytes, modernPQMaxChainBytes)
	}
	measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile)
	if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != presented {
		t.Fatalf("legacy measurement = %+v, want ok with the %d-byte presented leaf", measurement, presented)
	}
	row, _ := python312Row(t, EngineProfileLegacy, measurement)
	if row.Compatibility != CompatibilityProtocolIncompatible || !row.Compatibility.Rejected() {
		t.Fatalf("legacy row = %+v, want the over-budget chain conclusively rejected", row)
	}
	if hostOpensslSupportsHybrid(t) {
		modern := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
		if modern.Status != "ok" || modern.CertChainBytes == nil || *modern.CertChainBytes != presented {
			t.Fatalf("modern measurement = %+v, want ok with the %d-byte presented leaf", modern, presented)
		}
		modernRow, report := python312Row(t, EngineProfileModernPQ, modern)
		if modernRow.Status != "ok" || modernRow.Compatibility != CompatibilityCompatible || report.Outcome != OutcomeMeasured {
			t.Fatalf("modern row = %+v outcome = %s, want a compatible row under the 17 KiB budget", modernRow, report.Outcome)
		}
		return
	}
	modern := measurePeer(t, python312StackPrefix, EngineProfileModernPQ, peer.Listener.Addr().String(), caFile)
	if modern.Status != "tls_failed" || modern.Failure != "tls_unavailable" || modern.CertChainBytes != nil {
		t.Fatalf("modern measurement without a hybrid-capable host client = %+v, want fail-closed tls_unavailable without a chain", modern)
	}
	requireInconclusiveRow(t, EngineProfileModernPQ, modern)
}
