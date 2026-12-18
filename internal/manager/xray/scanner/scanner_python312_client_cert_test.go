package scanner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// python312UnsupportedReason is the normalized deployment-reply reason for a
// below-3.13 exchange whose peer solicited a client certificate. The adapter
// keeps the existing tls_failed/tls_unavailable shape; the specific limitation
// is documented in the fixture matrix, not as a new reason code or API state.
const python312UnsupportedReason = "deployment host cannot perform the required TLS observation"

// measurePeerReply is measurePeer returning the helper's raw wire reply so a
// fixture can pin the exact JSON members the helper emitted.
func measurePeerReply(t *testing.T, prefix, profile, peerAddr, caFile string, extraEnv ...string) (AddressMeasurement, string) {
	t.Helper()
	host, port := scriptPeerAddress(t, peerAddr)
	args := []string{"measure", scanFixtureDomain, host, port, profile, "3000"}
	env := append([]string{"SSL_CERT_FILE=" + caFile}, extraEnv...)
	raw, code := runDeploymentScriptSource(t, prefix+deploymentProbeSource, args, env, "")
	if code != 0 {
		t.Fatalf("helper %s exit=%d stdout=%q", profile, code, raw)
	}
	raw = strings.TrimSpace(raw)
	measurement, err := parseMeasureReply([]byte(raw), scanFixtureAddress)
	if err != nil {
		t.Fatalf("parse helper reply: %v (%s)", err, raw)
	}
	return measurement, raw
}

// requireClientCertUnsupported pins the exact terminal unsupported result: the
// helper reports one established TCP attempt as tls_failed/tls_unavailable with
// only connect_ms, no negotiation/chain/ALPN/group evidence and the existing
// normalized reason, and the scanner classifies the single address as a failed
// unknown_capability observation that cannot be selected.
func requireClientCertUnsupported(t *testing.T, profile string, measurement AddressMeasurement, rawReply string) (ScanResult, *ScanReport) {
	t.Helper()
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" || measurement.Attempts != 1 {
		t.Fatalf("measurement = %+v, want tls_failed/tls_unavailable with one attempt", measurement)
	}
	if measurement.ConnectMS == nil || *measurement.ConnectMS < 0 {
		t.Fatalf("measurement = %+v, want the established TCP attempt's connect_ms", measurement)
	}
	if measurement.TLSMS != nil || measurement.NegotiationMeasured || measurement.TLS13 || measurement.ALPN != "" ||
		measurement.ALPNH2 || measurement.X25519 || measurement.Curve != "" || measurement.CertValid ||
		measurement.CertChainBytes != nil || measurement.CertFailureKind != "" || measurement.PQCapable != nil ||
		measurement.GroupUnobserved || measurement.CurveInconclusive {
		t.Fatalf("measurement = %+v, want no TLS timing, chain, ALPN, certificate or group claim", measurement)
	}
	if measurement.Reason != python312UnsupportedReason {
		t.Fatalf("reason = %q, want the normalized deployment-host observation reason %q", measurement.Reason, python312UnsupportedReason)
	}
	var wire map[string]any
	if err := json.Unmarshal([]byte(rawReply), &wire); err != nil {
		t.Fatalf("helper reply %q is not JSON: %v", rawReply, err)
	}
	wantWireKeys := []string{"attempts", "connect_ms", "failure", "family", "measured_at", "status"}
	if len(wire) != len(wantWireKeys) {
		t.Fatalf("helper wire members = %v, want exactly %v", wire, wantWireKeys)
	}
	for _, key := range wantWireKeys {
		if _, ok := wire[key]; !ok {
			t.Fatalf("helper wire members = %v, missing %q", wire, key)
		}
	}
	if wire["status"] != "tls_failed" || wire["failure"] != "tls_unavailable" ||
		wire["attempts"] != float64(1) || wire["family"] != "ipv4" {
		t.Fatalf("helper wire = %v, want tls_failed/tls_unavailable, ipv4, attempts=1", wire)
	}
	row, report := python312Row(t, profile, measurement)
	if row.Status != "tls_failed" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility.Rejected() ||
		row.EngineProfile != profile || row.SampleCount != 1 || row.CertChainBytes != nil || row.NegotiationMeasured ||
		row.RTTMS != nil || row.TLS13 || row.ALPN != "" || row.ALPNH2 || row.X25519 || row.Curve != "" {
		t.Fatalf("row = %+v, want one unavailable unknown_capability observation without TLS evidence", row)
	}
	if row.Reason != python312UnsupportedReason {
		t.Fatalf("row reason = %q, want the normalized reason on the representative row", row.Reason)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Status != "tls_failed" || row.Addresses[0].Failure != "tls_unavailable" ||
		row.Addresses[0].Attempts != 1 || row.Addresses[0].Reason != python312UnsupportedReason ||
		row.Addresses[0].CertChainBytes != nil || row.Addresses[0].NegotiationMeasured {
		t.Fatalf("row addresses = %+v, want the unavailable reason kept on the address", row.Addresses)
	}
	if report.EngineProfile != profile || report.Outcome != OutcomeFailed ||
		report.Outcome == OutcomeMeasured || report.Outcome == OutcomeNoCompatibleTarget {
		t.Fatalf("report outcome = %s profile = %q, want a failed report under the same profile, neither measured nor no-compatible-target",
			report.Outcome, report.EngineProfile)
	}
	return row, report
}

// wantClientCertMeasuredControl pins the ordinary no-request deciding
// exchange: its own verified presented chain, h2, legacy X25519 and timings in
// one attempt, reaching a measured and compatible row.
func wantClientCertMeasuredControl(t *testing.T, measurement AddressMeasurement, rawReply string, shortBytes int) {
	t.Helper()
	if measurement.Status != "ok" || measurement.Failure != "" || measurement.CertChainBytes == nil ||
		*measurement.CertChainBytes != shortBytes {
		t.Fatalf("measurement = %+v, want ok with the deciding exchange's own %d-byte presented chain", measurement, shortBytes)
	}
	if !measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 || measurement.ALPN != "h2" ||
		measurement.Curve != "X25519" || !measurement.X25519 || !measurement.CertValid || measurement.Attempts != 1 ||
		measurement.ConnectMS == nil || measurement.TLSMS == nil {
		t.Fatalf("measurement = %+v, want verified TLS 1.3 h2 X25519 evidence and timings from one deciding exchange", measurement)
	}
	if !strings.Contains(rawReply, `"negotiation_measured":true`) {
		t.Fatalf("helper wire = %s, want an explicit negotiation measurement", rawReply)
	}
	row, report := python312Row(t, EngineProfileLegacy, measurement)
	if row.Status != "ok" || row.Compatibility != CompatibilityCompatible || row.EngineProfile != EngineProfileLegacy ||
		row.SampleCount != 1 || row.CertChainBytes == nil || *row.CertChainBytes != shortBytes ||
		report.Outcome != OutcomeMeasured || report.EngineProfile != EngineProfileLegacy {
		t.Fatalf("row = %+v outcome = %s, want a measured compatible legacy row with its own DER", row, report.Outcome)
	}
	if row.RTTMS == nil || *row.RTTMS != *measurement.ConnectMS+*measurement.TLSMS {
		t.Fatalf("row rtt_ms = %v, want the deciding exchange's own connect + tls total", row.RTTMS)
	}
}

// clientAuthPeerResult reports what a loopback peer observed for its accepted
// TLS connection.
type clientAuthPeerResult struct {
	err       error
	alpn      string
	peerCerts int
}

// startOpenTLS13Peer starts a TLS 1.3 loopback peer that presents the supplied
// chain for h2, enforces the client-certificate policy, optionally disables
// session tickets and keeps every accepted connection open and unread after its
// handshake, so the host client sees no server-initiated close. The counter
// records every offered ClientHello; the result channel reports the peer's own
// handshake outcome for the accepted connection.
func startOpenTLS13Peer(t *testing.T, certificate tls.Certificate, auth tls.ClientAuthType, disableTickets bool) (string, *atomic.Int32, <-chan clientAuthPeerResult) {
	t.Helper()
	var total atomic.Int32
	peer, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		CurvePreferences:       []tls.CurveID{tls.X25519},
		ClientAuth:             auth,
		Certificates:           []tls.Certificate{certificate},
		SessionTicketsDisabled: disableTickets,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			total.Add(1)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("listen client-auth peer: %v", err)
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
				// Keep the connection open and unread: no application data, no
				// close_notify; ordinary session tickets are the only records.
			}(raw.(*tls.Conn))
		}
	}()
	return peer.Addr().String(), &total, results
}

func receivePeerResult(t *testing.T, results <-chan clientAuthPeerResult) clientAuthPeerResult {
	t.Helper()
	select {
	case state := <-results:
		return state
	case <-time.After(5 * time.Second):
		t.Fatal("fixture: the host client never completed a handshake with the peer")
		return clientAuthPeerResult{}
	}
}

// clientCertRefusalBarrierConn holds a TLS server's post-flight write — the
// refusal alert for a missing client certificate — until released. The peer
// therefore reaches its own refusal while the scanner's retained output sees no
// alert at all.
type clientCertRefusalBarrierConn struct {
	net.Conn
	writes     *atomic.Int32
	refusalHit chan struct{}
	hitOnce    sync.Once
	release    <-chan struct{}
}

func (c *clientCertRefusalBarrierConn) Write(b []byte) (int, error) {
	if c.writes.Add(1) >= 2 {
		c.hitOnce.Do(func() { close(c.refusalHit) })
		select {
		case <-c.release:
		case <-time.After(8 * time.Second):
		}
	}
	return c.Conn.Write(b)
}

// startDelayedRefusalClientCertPeer starts a TLS 1.3 loopback peer that
// requires a client certificate, disables session tickets and withholds its
// refusal alert write until the fixture releases it after the helper
// measurement returned. The returned completion hook fails the test unless the
// withheld refusal was already reached by the peer while the scanner decided,
// then releases the barrier and returns the peer's own handshake result.
func startDelayedRefusalClientCertPeer(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen delayed client-auth peer: %v", err)
	}
	var total atomic.Int32
	var writes atomic.Int32
	var releaseOnce sync.Once
	release := make(chan struct{})
	refusalHit := make(chan struct{})
	results := make(chan clientAuthPeerResult, 1)
	t.Cleanup(func() {
		_ = listener.Close()
		releaseOnce.Do(func() { close(release) })
	})
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			results <- clientAuthPeerResult{err: err}
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		barrier := &clientCertRefusalBarrierConn{Conn: raw, writes: &writes, refusalHit: refusalHit, release: release}
		server := tls.Server(barrier, &tls.Config{
			MinVersion:             tls.VersionTLS13,
			NextProtos:             []string{"h2", "http/1.1"},
			CurvePreferences:       []tls.CurveID{tls.X25519},
			ClientAuth:             tls.RequireAndVerifyClientCert,
			Certificates:           []tls.Certificate{certificate},
			SessionTicketsDisabled: true,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				total.Add(1)
				return nil, nil
			},
		})
		handshakeErr := server.Handshake()
		state := server.ConnectionState()
		results <- clientAuthPeerResult{err: handshakeErr, alpn: state.NegotiatedProtocol, peerCerts: len(state.PeerCertificates)}
	}()
	completed := func(t *testing.T) clientAuthPeerResult {
		t.Helper()
		select {
		case <-refusalHit:
		default:
			t.Fatal("fixture: the delayed peer never reached its missing-client-certificate refusal")
		}
		select {
		case state := <-results:
			t.Fatalf("fixture: the delayed refusal peer was not withheld from the scanner's decision: %+v", state)
		default:
		}
		releaseOnce.Do(func() { close(release) })
		select {
		case state := <-results:
			return state
		case <-time.After(5 * time.Second):
			t.Fatal("fixture: the delayed refusal peer never finished after the barrier release")
			return clientAuthPeerResult{}
		}
	}
	return listener.Addr().String(), &total, completed
}

type clientCertArmOutcome int

const (
	clientCertArmUnsupported clientCertArmOutcome = iota
	clientCertArmMeasured
)

// TestHelperPython312ClientCertificateSolicitationStaysUnavailable is the one
// table-driven real-peer fixture for a below-3.13 exchange whose server sends a
// CertificateRequest: optional (ticketless or ticketed, accepting an empty
// response and idling open) and mandatory (prompt refusal or a withheld
// delayed refusal) solicitation all settle as the same terminal unsupported
// helper/row/report shape from one peer handshake with no fallback, while an
// ordinary no-request no-ticket open peer still keeps its own verified chain,
// ALPN and timings in one deciding exchange.
func TestHelperPython312ClientCertificateSolicitationStaysUnavailable(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	acceptedWithZeroCerts := func(t *testing.T, state clientAuthPeerResult) {
		t.Helper()
		if state.err != nil || state.alpn != "h2" || state.peerCerts != 0 {
			t.Fatalf("fixture peer did not accept an h2 handshake with zero client certificates: %+v", state)
		}
	}
	refusedMissingCert := func(t *testing.T, state clientAuthPeerResult) {
		t.Helper()
		if state.err == nil || !strings.Contains(state.err.Error(), "client didn't provide a certificate") || state.peerCerts != 0 {
			t.Fatalf("fixture peer did not independently reach its mandatory client-certificate refusal: %+v", state)
		}
	}
	arms := []struct {
		name      string
		outcome   clientCertArmOutcome
		start     func(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult)
		checkPeer func(t *testing.T, state clientAuthPeerResult)
	}{
		{
			name:    "optional ticketless open peer accepting an empty client certificate stays unavailable",
			outcome: clientCertArmUnsupported,
			start: func(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult) {
				addr, total, results := startOpenTLS13Peer(t, certificate, tls.RequestClientCert, true)
				return addr, total, func(t *testing.T) clientAuthPeerResult { return receivePeerResult(t, results) }
			},
			checkPeer: acceptedWithZeroCerts,
		},
		{
			name:      "mandatory ticketless peer with a withheld delayed refusal stays unavailable",
			outcome:   clientCertArmUnsupported,
			start:     startDelayedRefusalClientCertPeer,
			checkPeer: refusedMissingCert,
		},
		{
			name:    "mandatory prompt refusal stays unavailable",
			outcome: clientCertArmUnsupported,
			start: func(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult) {
				addr, total, results := startOpenTLS13Peer(t, certificate, tls.RequireAndVerifyClientCert, true)
				return addr, total, func(t *testing.T) clientAuthPeerResult { return receivePeerResult(t, results) }
			},
			checkPeer: refusedMissingCert,
		},
		{
			name:    "optional ticketed peer stays unavailable",
			outcome: clientCertArmUnsupported,
			start: func(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult) {
				addr, total, results := startOpenTLS13Peer(t, certificate, tls.RequestClientCert, false)
				return addr, total, func(t *testing.T) clientAuthPeerResult { return receivePeerResult(t, results) }
			},
			checkPeer: acceptedWithZeroCerts,
		},
		{
			name:    "ordinary no-request ticketless open peer keeps its deciding exchange",
			outcome: clientCertArmMeasured,
			start: func(t *testing.T, certificate tls.Certificate) (string, *atomic.Int32, func(*testing.T) clientAuthPeerResult) {
				addr, total, results := startOpenTLS13Peer(t, certificate, tls.NoClientCert, true)
				return addr, total, func(t *testing.T) clientAuthPeerResult { return receivePeerResult(t, results) }
			},
			checkPeer: acceptedWithZeroCerts,
		},
	}
	for _, arm := range arms {
		t.Run(arm.name, func(t *testing.T) {
			addr, handshakes, after := arm.start(t, short)
			measurement, rawReply := measurePeerReply(t, python312StackPrefix, EngineProfileLegacy, addr, caFile)
			state := after(t)
			if got := handshakes.Load(); got != 1 {
				t.Fatalf("peer saw %d handshakes, want only the one deciding exchange (no fallback)", got)
			}
			switch arm.outcome {
			case clientCertArmUnsupported:
				requireClientCertUnsupported(t, EngineProfileLegacy, measurement, rawReply)
			case clientCertArmMeasured:
				wantClientCertMeasuredControl(t, measurement, rawReply, shortBytes)
			}
			arm.checkPeer(t, state)
		})
	}
}

// TestHelperPython312UnsettledFrameIsRejected keeps the zero-exit requirement
// with an ordinary no-request frame: a complete valid first frame printed by a
// child that never exits is killed at the exchange deadline and contributes no
// negotiation, chain or timing observation, so the transport guard is proven
// rather than masked by the request veto.
func TestHelperPython312UnsettledFrameIsRejected(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, _, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	validEE := opensslH2EncryptedExtensions()
	plainSummary := opensslSummaryFrame(short.Certificate[0], "ALPN protocol: h2", scanFixtureDomain,
		"Peer Temp Key: X25519, 253 bits", "Verify return code: 0 (ok)")
	output := opensslHandshakeTrace(legacyOffer, validEE) + plainSummary
	dir := t.TempDir()
	outPath := filepath.Join(dir, "openssl.out")
	if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "openssl")
	// Prints a complete valid no-request frame and then never exits: only a
	// killed child remains when the exchange deadline is reached.
	script := fmt.Sprintf("#!/bin/sh\ncat %q\nexec sleep 30\n", outPath)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
	measurement := measurePeer(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
	if measurement.Status != "tls_failed" || measurement.Failure != "tls_timeout" ||
		measurement.CertChainBytes != nil || measurement.Attempts != 1 ||
		measurement.NegotiationMeasured || measurement.TLSMS != nil || measurement.TLS13 || measurement.ALPNH2 {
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

type clientCertRowOutcome int

const (
	clientCertRowUnsupported clientCertRowOutcome = iota
	clientCertRowUnproven
	clientCertRowMeasured
)

// TestHelperPython312ClientCertificateRequestVetoStaysFenced drives the shipped
// helper, decoder and ScanSNI row over source-shaped traces: a complete
// inbound type-13 CertificateRequest block is terminal wherever the retained
// trace reaches it (even out of order, after a non-zero exit, without a
// complete frame or from a killed child, and whatever alert follows), while
// negative controls that are not an actual inbound request block (stray text,
// outbound, mismatched or truncated blocks, an unsolicited outgoing client
// Certificate and request-looking diagnostics without a traced request) stay
// unproven and never make a malformed first frame usable. The retained fence
// controls (warning alert, fatal-alert veto, conflicting post-fence output)
// stay green.
func TestHelperPython312ClientCertificateRequestVetoStaysFenced(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	otherOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d, 0x0017}, []string{"h2", "http/1.1"}, []uint16{0x0304})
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
	emptyCertBlock := opensslHandshakeMsg(">>>", "Certificate", syntheticTLSHandshake(11, emptyBody))
	requestedBlock := opensslHandshakeMsg("<<<", "CertificateRequest", syntheticCertificateRequest())
	outboundRequestBlock := opensslHandshakeMsg(">>>", "CertificateRequest", syntheticCertificateRequest())
	wrongTypeRequestBlock := opensslHandshakeMsg("<<<", "CertificateRequest", syntheticTLSHandshake(11, emptyBody))
	truncatedRequestBlock := "<<< TLS 1.3, Handshake [length 0010], CertificateRequest\n" +
		hexBlockDump([]byte{0x0d, 0x00, 0x00, 0x0c})
	fatalAlert := opensslMsgBlock("<<< TLS 1.3, Alert [length 0002], fatal certificate_required", []byte{0x02, 0x74})
	warningAlert := opensslMsgBlock("<<< TLS 1.3, Alert [length 0002], warning close_notify", []byte{0x01, 0x00})
	serverFinishedHeader := strings.SplitN(opensslHandshakeMsg("<<<", "Finished", syntheticFinished()), "\n", 2)[0]
	plainTrace := opensslHandshakeTrace(legacyOffer, validEE)
	plainExchange := plainTrace + plainSummary
	optionalTrace := opensslOptionalClientCertTrace(legacyOffer, validEE, emptyBody)
	optionalExchange := optionalTrace + optionalSummary
	insertBeforeServerFinished := func(t *testing.T, trace, block string) string {
		t.Helper()
		return replaceOnce(t, trace, serverFinishedHeader, block+serverFinishedHeader)
	}
	rows := []struct {
		name     string
		output   func(*testing.T) string
		stderr   string
		exitCode int
		hang     bool
		outcome  clientCertRowOutcome
	}{
		{
			name:    "complete optional client-certificate exchange is terminal",
			output:  func(*testing.T) string { return optionalExchange },
			outcome: clientCertRowUnsupported,
		},
		{
			name:     "traced request with a non-zero child exit stays terminal",
			output:   func(*testing.T) string { return optionalExchange },
			exitCode: 1,
			outcome:  clientCertRowUnsupported,
		},
		{
			name:    "traced request without a complete frame stays terminal",
			output:  func(*testing.T) string { return optionalTrace },
			outcome: clientCertRowUnsupported,
		},
		{
			name:    "traced request from a killed child stays terminal",
			output:  func(*testing.T) string { return optionalExchange },
			hang:    true,
			outcome: clientCertRowUnsupported,
		},
		{
			name:    "traced request followed by a server fatal alert stays terminal",
			output:  func(*testing.T) string { return optionalExchange + fatalAlert },
			outcome: clientCertRowUnsupported,
		},
		{
			name:    "traced request followed by a warning alert stays terminal",
			output:  func(*testing.T) string { return optionalExchange + warningAlert },
			outcome: clientCertRowUnsupported,
		},
		{
			name:    "out-of-order post-handshake CertificateRequest block is veto-only",
			output:  func(*testing.T) string { return plainTrace + requestedBlock + plainSummary },
			outcome: clientCertRowUnsupported,
		},
		{
			name:    "post-frame inbound CertificateRequest block is veto-only",
			output:  func(*testing.T) string { return plainExchange + requestedBlock },
			outcome: clientCertRowUnsupported,
		},
		{
			name: "unsolicited outgoing client Certificate stays unproven",
			output: func(*testing.T) string {
				return opensslHandshakeTraceWithClientCert(legacyOffer, validEE, false, emptyBody) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "outgoing client Certificate before server Finished stays unproven",
			output: func(t *testing.T) string {
				return insertBeforeServerFinished(t, plainTrace, emptyCertBlock) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "outgoing client Certificate after client Finished stays unproven",
			output: func(t *testing.T) string {
				return replaceOnce(t, plainExchange, "---\nCertificate chain", emptyCertBlock+"---\nCertificate chain")
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "outbound CertificateRequest block is not an inbound request",
			output: func(t *testing.T) string {
				return insertBeforeServerFinished(t, plainTrace, outboundRequestBlock) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "CertificateRequest block with a mismatched handshake type is not a request",
			output: func(t *testing.T) string {
				return insertBeforeServerFinished(t, plainTrace, wrongTypeRequestBlock) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "truncated CertificateRequest block is not a request",
			output: func(t *testing.T) string {
				return insertBeforeServerFinished(t, plainTrace, truncatedRequestBlock) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name: "request block after a mismatched ClientHello offer is not proof",
			output: func(t *testing.T) string {
				otherTrace := opensslHandshakeTrace(otherOffer, validEE)
				return insertBeforeServerFinished(t, otherTrace, requestedBlock) + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name:    "requested signature diagnostics without a traced request stay unproven",
			output:  func(*testing.T) string { return plainTrace + optionalSummary },
			outcome: clientCertRowUnproven,
		},
		{
			name: "stray request-looking text line is not a trace block",
			output: func(t *testing.T) string {
				return insertBeforeServerFinished(t, plainTrace, "CertificateRequest\n") + plainSummary
			},
			outcome: clientCertRowUnproven,
		},
		{
			name:    "server fatal alert after the first frame stays unproven",
			output:  func(*testing.T) string { return plainExchange + fatalAlert },
			outcome: clientCertRowUnproven,
		},
		{
			name:    "ordinary no-request first frame measures",
			output:  func(*testing.T) string { return plainExchange },
			outcome: clientCertRowMeasured,
		},
		{
			name:    "server warning alert after the first frame stays measured",
			output:  func(*testing.T) string { return plainExchange + warningAlert },
			outcome: clientCertRowMeasured,
		},
		{
			name: "later summary with requested-signature diagnostics after the frame stays measured",
			output: func(*testing.T) string {
				return plainExchange + "---\nCertificate chain\n 0 s:CN=other.example.test\n   i:CN=other.example.test\n" +
					sigalgRequested + "\n" + sigalgShared + "\n"
			},
			outcome: clientCertRowMeasured,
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
			tail := fmt.Sprintf("exit %d", tc.exitCode)
			if tc.hang {
				tail = "exec sleep 30"
			}
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\ncat %q >&2\n%s\n", argvFile, outPath, errPath, tail)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
			measurement, rawReply := measurePeerReply(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			switch tc.outcome {
			case clientCertRowUnsupported:
				requireClientCertUnsupported(t, EngineProfileLegacy, measurement, rawReply)
				if total.Load() != 0 {
					t.Fatalf("peer saw %d fallback handshakes, want none after a terminal request veto", total.Load())
				}
			case clientCertRowUnproven:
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
			case clientCertRowMeasured:
				wantClientCertMeasuredControl(t, measurement, rawReply, shortBytes)
				if total.Load() != 0 {
					t.Fatalf("peer saw %d fallback handshakes, want none after a valid first frame", total.Load())
				}
			}
			if got := strings.Join(readRecordedArgv(t, argvFile), " "); !strings.Contains(got, "-nameopt RFC2253") || !strings.Contains(got, "-msg") {
				t.Fatalf("recorded argv = %q, want the single deciding exchange arguments", got)
			}
		})
	}
}

// TestHelperPython312SiblingPositiveAddressCannotCoverUnsupportedAddress pins
// the sibling-coverage invariant at the scanner seam: a soliciting address
// keeps its own unavailable reason on its own record, the destination stays
// partial evidence with unknown capability rather than compatible, and the
// fully positive sibling's evidence cannot fill the missing address evidence.
func TestHelperPython312SiblingPositiveAddressCannotCoverUnsupportedAddress(t *testing.T) {
	positiveAddr := scanFixtureAddress
	solicitingAddr := scanFixtureAddress.Next()
	unsupportedReply := `{"attempts":1,"connect_ms":2,"failure":"tls_unavailable","family":"ipv4","measured_at":"2026-01-02T03:04:05Z","status":"tls_failed"}`
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{positiveAddr, solicitingAddr}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			if address == positiveAddr {
				return deploymentOK(address, 2, 3), nil
			}
			return parseMeasureReply([]byte(unsupportedReply), address)
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.EngineProfile = EngineProfileLegacy
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "partial_evidence" || row.Compatibility != CompatibilityUnknownCapability ||
		row.Compatibility == CompatibilityCompatible || row.Compatibility.Rejected() ||
		report.Outcome != OutcomePartial || report.Outcome == OutcomeMeasured {
		t.Fatalf("row = %+v outcome = %s, want partial evidence with unknown capability", row, report.Outcome)
	}
	if !strings.Contains(row.Reason, "incomplete destination evidence: 1 of 2 resolved addresses") {
		t.Fatalf("row reason = %q, want the existing partial-evidence coverage reason", row.Reason)
	}
	if row.SampleCount != 2 || len(row.Addresses) != 2 {
		t.Fatalf("row = %+v, want both address observations and their summed sample count", row)
	}
	var soliciting *AddressMeasurement
	for index := range row.Addresses {
		if row.Addresses[index].Address == solicitingAddr.String() {
			soliciting = &row.Addresses[index]
		}
	}
	if soliciting == nil || soliciting.Status != "tls_failed" || soliciting.Failure != "tls_unavailable" ||
		soliciting.Attempts != 1 || soliciting.Reason != python312UnsupportedReason ||
		soliciting.CertChainBytes != nil || soliciting.NegotiationMeasured {
		t.Fatalf("soliciting address record = %+v, want its own unavailable reason and no TLS evidence", soliciting)
	}
}
