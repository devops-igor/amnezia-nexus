package scanner

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// collectorTruncationFiller returns complete output lines whose byte total
// exceeds the shipped collector's retained stdout prefix bound
// (RETAINED_PREFIX_BYTES = 2 MiB), so the production collector cap itself is
// what truncates the exchange. A trailing server fatal alert sits past the
// bound: the retained prefix cannot observe later drained evidence.
func collectorTruncationFiller() string {
	const line = "later drained collector output line 0123456789abcdef0123456789abcdef\n"
	var out strings.Builder
	for total := 0; total <= 2*1024*1024; total += len(line) {
		out.WriteString(line)
	}
	out.WriteString(opensslMsgBlock("<<< TLS 1.3, Alert [length 0002], fatal certificate_required", []byte{0x02, 0x74}))
	return out.String()
}

// TestHelperPython312CollectorTruncationIsInconclusive drives the shipped
// below-3.13 helper, its JSON decoder and ScanSNI through a scripted
// host-client exchange whose output reaches the collector's retained stdout
// prefix bound. A capped exchange is inconclusive: it yields the existing
// terminal unavailable observation with one established attempt, reports no
// chain/DER, ALPN, TLS timing or TLS negotiation evidence, is unknown_capability
// and non-selectable on the scanner row, and is never compatible or a
// conclusive protocol rejection. This includes the harder arm where a valid
// first summary frame is already present in the retained prefix and the later
// drained output is truncated. The same fixture without reaching the bound
// keeps its measured/compatible deciding exchange with its own DER, ALPN and
// timings.
func TestHelperPython312CollectorTruncationIsInconclusive(t *testing.T) {
	requireHostOpenssl(t)
	short, _, caFile, shortBytes, _ := generateDifferingChainCerts(t, scanFixtureDomain)
	legacyOffer := syntheticClientHello(scanFixtureDomain, []uint16{0x001d}, []string{"h2", "http/1.1"}, []uint16{0x0304})
	validEE := opensslH2EncryptedExtensions()
	plainSummary := opensslSummaryFrame(short.Certificate[0], "ALPN protocol: h2", scanFixtureDomain,
		"Peer Temp Key: X25519, 253 bits", "Verify return code: 0 (ok)")
	exchange := opensslHandshakeTrace(legacyOffer, validEE) + plainSummary
	replaceOnce := func(t *testing.T, source, old, replacement string) string {
		t.Helper()
		mutated := strings.Replace(source, old, replacement, 1)
		if mutated == source {
			t.Fatalf("fixture: %q not found in base output", old)
		}
		return mutated
	}
	const bound = 2 * 1024 * 1024
	hugeLine := strings.Repeat("A", bound+1024)
	drainedOverLimit := collectorTruncationFiller()
	if len(exchange) >= bound || len(exchange)+len(drainedOverLimit) <= bound {
		t.Fatalf("fixture: exchange = %d bytes, drained filler = %d bytes; want the control under and the truncated arm over the %d-byte collector bound",
			len(exchange), len(drainedOverLimit), bound)
	}
	arms := []struct {
		name     string
		output   func(*testing.T) string
		measured bool
	}{
		{
			name: "collector cap before a complete frame is inconclusive",
			output: func(t *testing.T) string {
				return replaceOnce(t, exchange, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\n"+hugeLine+"\n")
			},
		},
		{
			name: "complete first summary frame with later drained output truncated is inconclusive",
			output: func(*testing.T) string {
				return exchange + drainedOverLimit
			},
		},
		{
			name:     "under-limit exchange on the same fixture stays measured",
			output:   func(*testing.T) string { return exchange },
			measured: true,
		},
	}
	for _, arm := range arms {
		t.Run(arm.name, func(t *testing.T) {
			output := arm.output(t)
			if arm.measured && len(output) >= bound {
				t.Fatalf("fixture: control output is %d bytes and can reach the collector bound", len(output))
			}
			if !arm.measured && len(output) <= bound {
				t.Fatalf("fixture: truncated arm output is only %d bytes and cannot reach the collector bound", len(output))
			}
			dir := t.TempDir()
			outPath := filepath.Join(dir, "openssl.out")
			if err := os.WriteFile(outPath, []byte(output), 0o600); err != nil {
				t.Fatal(err)
			}
			argvFile := filepath.Join(dir, "openssl.argv")
			wrapper := filepath.Join(dir, "openssl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat %q\nexit 0\n", argvFile, outPath)
			if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			peer, total, _ := startSequencePeer(t, func(int, bool) tls.Certificate { return short })
			measurement, rawReply := measurePeerReply(t, python312StackPrefix, EngineProfileLegacy, peer.Listener.Addr().String(), caFile, wrapperPathEnv(dir))
			if total.Load() != 0 {
				t.Fatalf("peer saw %d handshakes, want none: the scripted host-client exchange alone decided", total.Load())
			}
			if got := strings.Join(readRecordedArgv(t, argvFile), " "); !strings.Contains(got, "-msg") || !strings.Contains(got, "-nameopt RFC2253") {
				t.Fatalf("recorded argv = %q, want the single deciding exchange arguments", got)
			}
			if arm.measured {
				wantClientCertMeasuredControl(t, measurement, rawReply, shortBytes)
				return
			}
			// A capped exchange is unproven and yields the existing terminal
			// unavailable observation shape: one established attempt, the
			// normalized deployment reason and no adopted TLS evidence.
			requireClientCertUnsupported(t, EngineProfileLegacy, measurement, rawReply)
		})
	}
}
