package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func int64Ptr(v int64) *int64 { return &v }

func rawFirstResult(t *testing.T, report *ScanReport) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded struct {
		Results []map[string]json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if len(decoded.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(decoded.Results))
	}
	return decoded.Results[0]
}

func TestScanSNIReportsActualProbeAttempts(t *testing.T) {
	t.Run("single attempt", func(t *testing.T) {
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return deploymentOK(address, 5, 9), nil
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 || report.Results[0].Status != "ok" {
			t.Fatalf("results = %+v, want one ok candidate", report.Results)
		}
		if deployment.measuredCount() != 1 {
			t.Fatalf("measurement calls = %d, want 1", deployment.measuredCount())
		}
		if report.Results[0].SampleCount != 1 {
			t.Fatalf("sample_count = %d, want 1", report.Results[0].SampleCount)
		}
		if report.Results[0].RTTMS == nil || *report.Results[0].RTTMS != 14 {
			t.Fatalf("rtt_ms = %v, want native connect+tls 14", report.Results[0].RTTMS)
		}
		fields := rawFirstResult(t, report)
		if string(fields["sample_count"]) != "1" {
			t.Fatalf("wire sample_count = %s, want 1", fields["sample_count"])
		}
	})

	t.Run("curve retry counts both attempts", func(t *testing.T) {
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return deploymentTLSFailed(address, "X25519 retry inconclusive: tls handshake failed", 2, true, false, true), nil
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 || report.Results[0].Status != "tls_failed" {
			t.Fatalf("results = %+v, want the inconclusive candidate reported as tls_failed", report.Results)
		}
		if deployment.measuredCount() != 1 {
			t.Fatalf("measurement calls = %d, want 1", deployment.measuredCount())
		}
		if report.Results[0].SampleCount != 2 {
			t.Fatalf("sample_count = %d, want 2 reported attempts", report.Results[0].SampleCount)
		}
		fields := rawFirstResult(t, report)
		if string(fields["sample_count"]) != "2" {
			t.Fatalf("wire sample_count = %s, want 2", fields["sample_count"])
		}
	})

	t.Run("never probed candidate omits count", func(t *testing.T) {
		deployment := &stubDeployment{}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain, scanFixtureUnresolved))
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		var decoded struct {
			Results []struct {
				Domain      string `json:"domain"`
				SampleCount *int   `json:"sample_count"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		for _, res := range decoded.Results {
			if res.Domain == scanFixtureUnresolved && res.SampleCount != nil {
				t.Fatalf("never-probed candidate sample_count = %d, want omitted", *res.SampleCount)
			}
		}
	})
}

func TestScanSNIWireNegotiationPresence(t *testing.T) {
	t.Run("tcp failure reports no negotiation measurement", func(t *testing.T) {
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return deploymentConnectFailed(address, "tcp dial timed out"), nil
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 {
			t.Fatalf("results = %d, want 1", len(report.Results))
		}
		res := report.Results[0]
		if res.Status != "tls_failed" {
			t.Fatalf("status = %q, want tls_failed", res.Status)
		}
		if res.NegotiationMeasured {
			t.Fatal("a failed connect must not report measured negotiation checks")
		}
		if res.RTTMS != nil {
			t.Fatalf("rtt_ms = %d, want absent when no handshake completed", *res.RTTMS)
		}
		if res.SampleCount != 1 {
			t.Fatalf("sample_count = %d, want 1 attempt performed", res.SampleCount)
		}
		fields := rawFirstResult(t, report)
		if string(fields["negotiation_measured"]) != "false" {
			t.Fatalf("wire negotiation_measured = %s, want false", fields["negotiation_measured"])
		}
		if _, present := fields["rtt_ms"]; present {
			t.Fatal("wire rtt_ms must be absent when no handshake completed")
		}
		if _, present := fields["alpn"]; present {
			t.Fatal("wire alpn must be absent when no handshake completed")
		}
		if string(fields["sample_count"]) != "1" {
			t.Fatalf("wire sample_count = %s, want 1", fields["sample_count"])
		}
	})

	t.Run("completed inconclusive handshake records observed false", func(t *testing.T) {
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				return deploymentTLSFailed(address, "X25519 retry inconclusive: tls handshake failed", 1, true, false, true), nil
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 {
			t.Fatalf("results = %d, want 1", len(report.Results))
		}
		res := report.Results[0]
		if res.Status != "tls_failed" {
			t.Fatalf("status = %q, want tls_failed", res.Status)
		}
		if !res.NegotiationMeasured || !res.TLS13 || res.X25519 {
			t.Fatalf("result = %+v, want measured TLS 1.3 handshake with observed X25519=false", res)
		}
		if res.RTTMS == nil {
			t.Fatal("a completed handshake must carry rtt_ms even when it rounds to zero")
		}
		fields := rawFirstResult(t, report)
		if string(fields["negotiation_measured"]) != "true" {
			t.Fatalf("wire negotiation_measured = %s, want true", fields["negotiation_measured"])
		}
		if string(fields["x25519"]) != "false" {
			t.Fatalf("wire x25519 = %s, want observed false", fields["x25519"])
		}
		if string(fields["tls13"]) != "true" {
			t.Fatalf("wire tls13 = %s, want true", fields["tls13"])
		}
		if _, present := fields["rtt_ms"]; !present {
			t.Fatal("wire rtt_ms must be present for a completed handshake")
		}
	})
}

func TestScanReportJSONPreservesObservedZeroDuration(t *testing.T) {
	zero := int64(0)
	report := ScanReport{
		ScannedAt: time.Now().UTC(),
		ServerIP:  "198.51.100.1",
		Scope:     ScopeDeploymentHost,
		Results: []ScanResult{{
			Domain:              "zero.example.net",
			Status:              "ok",
			NegotiationMeasured: true,
			TLS13:               true,
			X25519:              true,
			ALPN:                "h2",
			ALPNH2:              true,
			RTTMS:               &zero,
			SampleCount:         1,
		}},
	}

	fields := rawFirstResult(t, &report)
	if value, present := fields["rtt_ms"]; !present || string(value) != "0" {
		t.Fatalf("wire rtt_ms = %s (present=%v), want observed 0", value, present)
	}

	report.Results[0].RTTMS = nil
	fields = rawFirstResult(t, &report)
	if _, present := fields["rtt_ms"]; present {
		t.Fatal("wire rtt_ms must be absent when the duration was not measured")
	}
}

func TestScanSNIPropagatesDeploymentUnavailable(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(_ context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return AddressMeasurement{}, ErrDeploymentProbeUnavailable
		},
	}
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if !errors.Is(err, ErrDeploymentProbeUnavailable) || report != nil {
		t.Fatalf("unavailable deployment path report=%+v error=%v, want explicit unavailable error", report, err)
	}
}
