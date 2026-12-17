package scanner

import (
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// python312StackPrefix hides the Python 3.13 SSLSocket.get_unverified_chain
// API from the host interpreter, so the shipped helper exercises its Python
// below 3.13 chain-measurement path against a real loopback TLS peer.
const python312StackPrefix = `import ssl as _ssl
if hasattr(_ssl.SSLSocket, "get_unverified_chain"):
    delattr(_ssl.SSLSocket, "get_unverified_chain")
`

// python312NoOpensslPrefix is the Python below 3.13 host shape without the
// fallback mechanism: no chain API and no openssl client on PATH.
const python312NoOpensslPrefix = python312StackPrefix + `import shutil as _shutil
_shutil.which = lambda name: None
`

func requireHostOpenssl(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("fixture prerequisite: host openssl client is required to exercise the Python < 3.13 chain fallback: %v", err)
	}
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

// TestHelperPython312FallbackMatchesPrimaryChainBytes proves the Python below
// 3.13 chain path measures the same presented chain bytes as the Python 3.13+
// path for both profiles: the deciding handshake has no get_unverified_chain()
// and the shipped helper obtains the presented chain from the host openssl
// client over a profile-shaped verified handshake. The attempt count, group
// evidence, ALPN and compatibility outcome must match the primary path.
func TestHelperPython312FallbackMatchesPrimaryChainBytes(t *testing.T) {
	requireHostOpenssl(t)
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("resolve host openssl client: %v", err)
	}
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	leafDER := peer.TLS.Certificates[0].Certificate[0]
	wantChain := len(leafDER)

	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			primary := runMeasureHelper(t, "", host, port, profile, caFile, netip.MustParseAddr(host))
			if primary.Status != "ok" || primary.CertChainBytes == nil || *primary.CertChainBytes != wantChain {
				t.Fatalf("Python 3.13+ primary measurement = %+v, want ok with the %d-byte presented leaf", primary, wantChain)
			}
			wrapperDir := t.TempDir()
			argvPath := filepath.Join(wrapperDir, "openssl.argv")
			wrapper := filepath.Join(wrapperDir, "openssl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexec %q \"$@\"\n", argvPath, realOpenssl)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			pathEnv := "PATH=" + wrapperDir + string(os.PathListSeparator) + os.Getenv("PATH")
			fallback := runMeasureHelper(t, python312StackPrefix, host, port, profile, caFile, netip.MustParseAddr(host), pathEnv)
			if fallback.Status != "ok" {
				t.Fatalf("Python < 3.13 fallback measurement = %+v, want ok", fallback)
			}
			wantArgv := []string{
				"s_client", "-connect", host + ":" + port,
				"-servername", scanFixtureDomain,
				"-verify_hostname", scanFixtureDomain,
				"-verify_return_error", "-showcerts",
				"-alpn", "h2,http/1.1", "-tls1_3",
			}
			if profile == EngineProfileLegacy {
				wantArgv = append(wantArgv, "-groups", "X25519")
			}
			rawArgv, err := os.ReadFile(argvPath)
			if err != nil {
				t.Fatalf("read recorded openssl argv: %v", err)
			}
			gotArgv := strings.Split(strings.TrimSuffix(string(rawArgv), "\n"), "\n")
			if strings.Join(gotArgv, "\x00") != strings.Join(wantArgv, "\x00") {
				t.Fatalf("openssl fallback argv = %v, want %v", gotArgv, wantArgv)
			}
			if fallback.CertChainBytes == nil || *fallback.CertChainBytes != *primary.CertChainBytes {
				t.Fatalf("fallback chain bytes = %s, want the primary %d presented bytes", derefInt(fallback.CertChainBytes), *primary.CertChainBytes)
			}
			if fallback.CertChainBytes == nil || *fallback.CertChainBytes != wantChain {
				t.Fatalf("fallback chain bytes = %s, want %d", derefInt(fallback.CertChainBytes), wantChain)
			}
			if !fallback.NegotiationMeasured || !fallback.TLS13 || !fallback.ALPNH2 || fallback.ALPN != "h2" || !fallback.CertValid {
				t.Fatalf("fallback negotiation evidence = %+v, want the deciding handshake's TLS 1.3 h2 evidence retained", fallback)
			}
			if fallback.Attempts != primary.Attempts {
				t.Fatalf("fallback attempts = %d, want the primary %d", fallback.Attempts, primary.Attempts)
			}
			if fallback.Curve != primary.Curve || fallback.X25519 != primary.X25519 || fallback.GroupUnobserved != primary.GroupUnobserved {
				t.Fatalf("fallback group evidence = %+v, want the primary curve/x25519/group_unobserved evidence", fallback)
			}
			if profile == EngineProfileLegacy && fallback.Curve != "X25519" {
				t.Fatalf("legacy fallback curve = %q, want X25519", fallback.Curve)
			}
			if profile == EngineProfileModernPQ && !fallback.GroupUnobserved {
				t.Fatalf("modern_pq fallback group evidence = %+v, want the allowed unobserved group descriptor", fallback)
			}
			if class := deriveCompatibility(profile, fallback.Status, []AddressMeasurement{fallback}); class != CompatibilityCompatible {
				t.Fatalf("fallback compatibility = %q, want compatible", class)
			}
		})
	}
}

// TestHelperPython312FallbackOverLimitChainKeepsBudgetPerProfile drives the
// fallback against a peer whose presented leaf lands between the legacy and
// modern_pq budgets: the measured chain still rejects the legacy profile as a
// conclusive over-budget rejection and stays compatible for modern_pq.
func TestHelperPython312FallbackOverLimitChainKeepsBudgetPerProfile(t *testing.T) {
	requireHostOpenssl(t)
	peer, caFile := startLargeChainPeer(t, scanFixtureDomain)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	presented := len(peer.TLS.Certificates[0].Certificate[0])
	if presented <= legacyMaxChainBytes || presented >= modernPQMaxChainBytes {
		t.Fatalf("fixture presented leaf = %d bytes, want strictly between %d and %d", presented, legacyMaxChainBytes, modernPQMaxChainBytes)
	}
	for _, tc := range []struct {
		profile string
		want    Compatibility
	}{
		{profile: EngineProfileLegacy, want: CompatibilityProtocolIncompatible},
		{profile: EngineProfileModernPQ, want: CompatibilityCompatible},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			primary := runMeasureHelper(t, "", host, port, tc.profile, caFile, netip.MustParseAddr(host))
			if primary.Status != "ok" || primary.CertChainBytes == nil || *primary.CertChainBytes != presented {
				t.Fatalf("Python 3.13+ primary measurement = %+v, want ok with the %d-byte presented leaf", primary, presented)
			}
			fallback := runMeasureHelper(t, python312StackPrefix, host, port, tc.profile, caFile, netip.MustParseAddr(host))
			if fallback.Status != "ok" || fallback.CertChainBytes == nil || *fallback.CertChainBytes != presented {
				t.Fatalf("Python < 3.13 fallback measurement = %+v, want ok with the %d-byte presented leaf", fallback, presented)
			}
			if class := deriveCompatibility(tc.profile, fallback.Status, []AddressMeasurement{fallback}); class != tc.want {
				t.Fatalf("fallback compatibility = %q, want %q", class, tc.want)
			}
		})
	}
}

// TestHelperPython312FallbackMissingMechanismStaysInconclusive proves the
// fallback fails closed when the host has neither the chain API nor the
// openssl client: no chain size is reported, the completed negotiation is
// retained, the row stays inconclusive (never compatible or selectable) and
// the reason names the unmeasured certificate chain.
func TestHelperPython312FallbackMissingMechanismStaysInconclusive(t *testing.T) {
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	for _, profile := range []string{EngineProfileLegacy, EngineProfileModernPQ} {
		t.Run(profile, func(t *testing.T) {
			measurement := runMeasureHelper(t, python312NoOpensslPrefix, host, port, profile, caFile, scanFixtureAddress)
			if measurement.CertChainBytes != nil {
				t.Fatalf("measurement = %+v, want no chain size without the fallback mechanism", measurement)
			}
			if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" ||
				!measurement.NegotiationMeasured || !measurement.TLS13 || !measurement.ALPNH2 {
				t.Fatalf("measurement = %+v, want inconclusive tls_unavailable with the completed negotiation recorded", measurement)
			}
			if !strings.Contains(measurement.Reason, "certificate chain") {
				t.Fatalf("reason = %q, want the unmeasured certificate chain named", measurement.Reason)
			}
			class := deriveCompatibility(profile, measurement.Status, []AddressMeasurement{measurement})
			if class != CompatibilityUnknownCapability || class.Rejected() || class == CompatibilityCompatible {
				t.Fatalf("class = %q, want unknown capability (inconclusive, never compatible or rejected)", class)
			}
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
			row := report.Results[0]
			if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability ||
				row.Compatibility.Rejected() || report.Outcome == OutcomeMeasured || report.Outcome == OutcomeNoCompatibleTarget {
				t.Fatalf("row = %+v outcome = %s, want a non-selectable inconclusive row", row, report.Outcome)
			}
		})
	}
}

type opensslSample struct {
	protocol string
	alpn     string
	verify   string
	certs    [][]byte
}

func opensslSampleOutput(sample opensslSample) string {
	var out strings.Builder
	out.WriteString("CONNECTED(00000003)\n---\nCertificate chain\n")
	for index, der := range sample.certs {
		out.WriteString(fmt.Sprintf(" %d s:CN=fixture.test\n", index))
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	if sample.protocol != "" {
		out.WriteString(fmt.Sprintf("New, %s, Cipher is TLS_AES_256_GCM_SHA384\n", sample.protocol))
	}
	if sample.alpn != "" {
		out.WriteString("ALPN protocol: " + sample.alpn + "\n")
	}
	if sample.verify != "" {
		out.WriteString(sample.verify + "\n")
	}
	out.WriteString("---\n")
	return out.String()
}

// TestHelperPython312FallbackRequiresVerifiedProfileShapedHandshake drives the
// fallback against a stub openssl client that returns a presented chain inside
// output which is not a verified TLS 1.3 h2 handshake. None of those outputs
// may be accepted as chain evidence; only the verified profile-shaped output
// is measured.
func TestHelperPython312FallbackRequiresVerifiedProfileShapedHandshake(t *testing.T) {
	peer, caFile := startScriptPeer(t, scanFixtureDomain, nil)
	host, port := scriptPeerAddress(t, peer.Listener.Addr().String())
	certificate, _, caDER := generateTestCertificateDetails(t, scanFixtureDomain)
	leafDER := certificate.Certificate[0]
	chainDER := len(leafDER) + len(caDER)
	certs := [][]byte{leafDER, caDER}

	runStub := func(t *testing.T, output string, exitCode int) AddressMeasurement {
		t.Helper()
		dir := t.TempDir()
		outPath := filepath.Join(dir, "openssl.out")
		if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
			t.Fatal(err)
		}
		stubPath := filepath.Join(dir, "openssl")
		script := fmt.Sprintf("#!/bin/sh\ncat %q\nexit %d\n", outPath, exitCode)
		if err := os.WriteFile(stubPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		prefix := python312StackPrefix + fmt.Sprintf("import shutil as _shutil\n_shutil.which = lambda name: %q\n", stubPath)
		return runMeasureHelper(t, prefix, host, port, EngineProfileLegacy, caFile, netip.MustParseAddr(host))
	}

	for _, tc := range []struct {
		name      string
		sample    opensslSample
		exitCode  int
		wantChain bool
	}{
		{
			name:      "verified TLS 1.3 h2 chain is measured",
			sample:    opensslSample{protocol: "TLSv1.3", alpn: "h2", verify: "Verify return code: 0 (ok)", certs: certs},
			wantChain: true,
		},
		{
			name:   "hostname mismatch verification failure is not measured",
			sample: opensslSample{protocol: "TLSv1.3", alpn: "h2", verify: "Verify return code: 62 (hostname mismatch)", certs: certs},
		},
		{
			name:   "untrusted chain verification failure is not measured",
			sample: opensslSample{protocol: "TLSv1.3", alpn: "h2", verify: "Verify return code: 20 (unable to get local issuer certificate)", certs: certs},
		},
		{
			name:   "missing verification line is not measured",
			sample: opensslSample{protocol: "TLSv1.3", alpn: "h2", certs: certs},
		},
		{
			name:   "wrong ALPN is not measured",
			sample: opensslSample{protocol: "TLSv1.3", alpn: "http/1.1", verify: "Verify return code: 0 (ok)", certs: certs},
		},
		{
			name:   "TLS 1.2 protocol is not measured",
			sample: opensslSample{protocol: "TLSv1.2", alpn: "h2", verify: "Verify return code: 0 (ok)", certs: certs},
		},
		{
			name:     "nonzero openssl exit is not measured",
			sample:   opensslSample{protocol: "TLSv1.3", alpn: "h2", verify: "Verify return code: 0 (ok)", certs: certs},
			exitCode: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			measurement := runStub(t, opensslSampleOutput(tc.sample), tc.exitCode)
			if tc.wantChain {
				if measurement.Status != "ok" || measurement.CertChainBytes == nil || *measurement.CertChainBytes != chainDER {
					t.Fatalf("measurement = %+v, want ok with the %d-byte presented chain", measurement, chainDER)
				}
				if class := deriveCompatibility(EngineProfileLegacy, measurement.Status, []AddressMeasurement{measurement}); class != CompatibilityCompatible {
					t.Fatalf("compatibility = %q, want compatible", class)
				}
				return
			}
			if measurement.CertChainBytes != nil {
				t.Fatalf("measurement = %+v, want no chain size from unverified or wrong-profile openssl output", measurement)
			}
			if measurement.Status != "tls_failed" || measurement.Failure != "tls_unavailable" || !measurement.NegotiationMeasured {
				t.Fatalf("measurement = %+v, want inconclusive tls_unavailable with the deciding negotiation retained", measurement)
			}
			if !strings.Contains(measurement.Reason, "certificate chain") {
				t.Fatalf("reason = %q, want the unmeasured certificate chain named", measurement.Reason)
			}
			class := deriveCompatibility(EngineProfileLegacy, measurement.Status, []AddressMeasurement{measurement})
			if class != CompatibilityUnknownCapability || class.Rejected() || class == CompatibilityCompatible {
				t.Fatalf("compatibility = %q, want unknown capability (never compatible or rejected)", class)
			}
		})
	}
}
