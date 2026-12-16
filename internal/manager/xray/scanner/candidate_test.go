package scanner

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A native candidate with one positively compatible address and one address
// whose observation timed out or could not be measured has no proved
// incompatibility: it must stay partial evidence with the full resolved set,
// every per-address observation and the positive representative timing.
func TestScanSNICompatibleSampleAndInconclusiveAddressIsPartialEvidence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		secondBody string
		secondStat string
	}{
		{
			name:       "tls handshake timeout",
			secondBody: `"status":"tls_failed","attempts":1,"connect_ms":2,"failure":"tls_timeout"`,
			secondStat: "tls_failed",
		},
		{
			name:       "measurement timed out without an observation",
			secondBody: `"status":"unavailable","attempts":1,"failure":"timeout"`,
			secondStat: "unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
				if strings.HasPrefix(command, "python3 - resolve ") {
					return `{"status":"ok","families":{"ipv4":"answers","ipv6":"no_data"},"answers":[{"address":"11.0.0.3","family":"ipv4"},{"address":"11.0.0.4","family":"ipv4"}]}`, "", 0, nil
				}
				if !strings.HasPrefix(command, "python3 - measure ") {
					return "", "", 2, nil
				}
				body := tc.secondBody
				if strings.Contains(command, "'11.0.0.3'") {
					body = `"status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"cert_valid":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true`
				}
				return fmt.Sprintf(`{"family":"ipv4","measured_at":"%s",%s}`, time.Now().UTC().Format(time.RFC3339Nano), body), "", 0, nil
			})
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("192.0.2.200"), stubScanOptions(t, probe, "partial.example.test"))
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
			if report.Outcome != OutcomePartial {
				t.Fatalf("outcome=%s, want partial for the sole partial_evidence row", report.Outcome)
			}
			row := report.Results[0]
			if row.Status != "partial_evidence" || !row.NegotiationMeasured || !row.TLS13 || !row.X25519 || row.ALPN != "h2" || !row.ALPNH2 {
				t.Fatalf("row=%+v, want partial_evidence with the positive representative negotiation", row)
			}
			if row.RTTMS == nil || *row.RTTMS != 5 || row.SampleCount != 2 {
				t.Fatalf("rtt_ms=%v sample_count=%d, want the positive 2+3 ms timing over two attempts", row.RTTMS, row.SampleCount)
			}
			if len(row.ResolvedIPs) != 2 || row.ResolvedIPs[0] != "11.0.0.3" || row.ResolvedIPs[1] != "11.0.0.4" {
				t.Fatalf("resolved_ips=%v, want the full canonical resolved set", row.ResolvedIPs)
			}
			if len(row.Addresses) != 2 {
				t.Fatalf("addresses=%+v, want both per-address observations", row.Addresses)
			}
			positive, failed := row.Addresses[0], row.Addresses[1]
			if positive.Address != "11.0.0.3" || positive.Status != "ok" ||
				positive.ConnectMS == nil || *positive.ConnectMS != 2 || positive.TLSMS == nil || *positive.TLSMS != 3 {
				t.Fatalf("positive observation=%+v, want the compatible 2/3 ms sample", positive)
			}
			if failed.Address != "11.0.0.4" || failed.Status != tc.secondStat || failed.Reason == "" {
				t.Fatalf("inconclusive observation=%+v, want %s with its reason retained", failed, tc.secondStat)
			}
			if !strings.Contains(row.Reason, "incomplete destination evidence") || !strings.Contains(row.Reason, "1 of 2") {
				t.Fatalf("reason=%q, want diagnostic partial-evidence coverage reason", row.Reason)
			}
		})
	}
}

// A completed negotiation that proves the endpoint does not offer the
// compatible profile is still a conclusive rejection even when another
// address of the same candidate is compatible.
func TestScanSNICompatibleSampleAndObservedIncompatibilityStaysFailed(t *testing.T) {
	probe := NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		if strings.HasPrefix(command, "python3 - resolve ") {
			return `{"status":"ok","families":{"ipv4":"answers","ipv6":"no_data"},"answers":[{"address":"11.0.0.3","family":"ipv4"},{"address":"11.0.0.4","family":"ipv4"}]}`, "", 0, nil
		}
		if !strings.HasPrefix(command, "python3 - measure ") {
			return "", "", 2, nil
		}
		body := `"status":"tls_failed","attempts":1,"connect_ms":2,"tls_ms":3,"failure":"alpn_mismatch","negotiation_measured":true,"tls13":true,"cert_valid":true,"alpn":"http/1.1","alpn_h2":false`
		if strings.Contains(command, "'11.0.0.3'") {
			body = `"status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"cert_valid":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true`
		}
		return fmt.Sprintf(`{"family":"ipv4","measured_at":"%s",%s}`, time.Now().UTC().Format(time.RFC3339Nano), body), "", 0, nil
	})
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("192.0.2.200"), stubScanOptions(t, probe, "incompatible.example.test"))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if report.Outcome != OutcomeNoCompatibleTarget {
		t.Fatalf("outcome=%s, want no-compatible-target for the observed HTTP/1.1 rejection", report.Outcome)
	}
	row := report.Results[0]
	if row.Status != "tls_failed" || !strings.Contains(row.Reason, "ALPN") {
		t.Fatalf("row=%+v, want tls_failed naming the observed ALPN rejection", row)
	}
	if len(row.ResolvedIPs) != 2 || len(row.Addresses) != 2 {
		t.Fatalf("row resolved=%v addresses=%+v, want both addresses retained", row.ResolvedIPs, row.Addresses)
	}
}

// Two compatible observations still produce complete coverage in a measured
// report.
func TestScanSNICompatibleSampleAndTimeoutControlCompleteCoverage(t *testing.T) {
	probe := NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		if strings.HasPrefix(command, "python3 - resolve ") {
			return `{"status":"ok","families":{"ipv4":"answers","ipv6":"no_data"},"answers":[{"address":"11.0.0.3","family":"ipv4"},{"address":"11.0.0.4","family":"ipv4"}]}`, "", 0, nil
		}
		if !strings.HasPrefix(command, "python3 - measure ") {
			return "", "", 2, nil
		}
		return fmt.Sprintf(`{"family":"ipv4","measured_at":"%s","status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"cert_valid":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true}`, time.Now().UTC().Format(time.RFC3339Nano)), "", 0, nil
	})
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("192.0.2.200"), stubScanOptions(t, probe, "complete.example.test"))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if report.Outcome != OutcomeMeasured {
		t.Fatalf("outcome=%s, want measured for complete compatible coverage", report.Outcome)
	}
	row := report.Results[0]
	if row.Status != "ok" || len(row.ResolvedIPs) != 2 || len(row.Addresses) != 2 || row.RTTMS == nil || *row.RTTMS != 5 {
		t.Fatalf("row=%+v, want ok over the full resolved set with representative timing", row)
	}
}
