package scanner

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestScanSNIReportCarriesMeasurementEvidence pins the fields the deployment
// dialog needs to present scan evidence honestly: when the measurement was
// taken, how many probes back each candidate and the native per-address
// observation with its server-side origin, timestamp and separate durations.
func TestScanSNIReportCarriesMeasurementEvidence(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentOK(address, 4, 9), nil
		},
	}
	before := time.Now().UTC().Add(-time.Second)
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain, scanFixtureUnresolved))
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	if report.Scope != ScopeDeploymentHost {
		t.Fatalf("scope = %q, want %q", report.Scope, ScopeDeploymentHost)
	}
	if report.ScannedAt.IsZero() {
		t.Fatal("ScannedAt must be recorded for a completed scan")
	}
	after := time.Now().UTC().Add(time.Second)
	if report.ScannedAt.Before(before) || report.ScannedAt.After(after) {
		t.Fatalf("ScannedAt = %v, want within [%v, %v]", report.ScannedAt, before, after)
	}
	if report.ScannedAt.Location() != time.UTC {
		t.Fatalf("ScannedAt location = %v, want UTC", report.ScannedAt.Location())
	}

	byDomain := map[string]ScanResult{}
	for _, res := range report.Results {
		byDomain[res.Domain] = res
	}

	okRes, okFound := byDomain[scanFixtureDomain]
	if !okFound || okRes.Status != "ok" || report.Outcome != OutcomePartial {
		t.Fatalf("probed candidate = %+v, outcome = %q, want an ok result in a partial scan", okRes, report.Outcome)
	}
	if okRes.SampleCount != 1 {
		t.Fatalf("ok result SampleCount = %d, want 1", okRes.SampleCount)
	}
	if !okRes.NegotiationMeasured {
		t.Fatal("ok result must report measured negotiation")
	}
	if okRes.RTTMS == nil || *okRes.RTTMS != 13 {
		t.Fatalf("ok result RTTMS = %v, want native connect+tls 13", okRes.RTTMS)
	}
	if len(okRes.Addresses) != 1 {
		t.Fatalf("ok result Addresses = %+v, want one tested address", okRes.Addresses)
	}
	observation := okRes.Addresses[0]
	if observation.Address != scanFixtureAddress.String() || observation.Origin != OriginDeploymentHost ||
		observation.MeasuredAt.IsZero() || observation.ConnectMS == nil || *observation.ConnectMS != 4 ||
		observation.TLSMS == nil || *observation.TLSMS != 9 {
		t.Fatalf("address observation = %+v, want native server-side connect/tls observations", observation)
	}

	unprobed, unprobedFound := byDomain[scanFixtureUnresolved]
	if !unprobedFound || unprobed.Status != "dns_failed" || unprobed.Compatibility != "" {
		t.Fatalf("unresolved candidate = %+v, want a dns_failed result outside the compatibility vocabulary", unprobed)
	}
	if unprobed.SampleCount != 0 {
		t.Fatalf("unresolved candidate SampleCount = %d, want 0 (never probed)", unprobed.SampleCount)
	}
	if unprobed.NegotiationMeasured || unprobed.RTTMS != nil || len(unprobed.Addresses) != 0 {
		t.Fatalf("never-probed candidate carries measurement evidence: %+v", unprobed)
	}
	if strings.TrimSpace(unprobed.Reason) == "" {
		t.Fatal("unresolved candidate must carry its resolution failure reason")
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded struct {
		Scope     string `json:"scope"`
		ScannedAt string `json:"scanned_at"`
		Results   []struct {
			Domain              string `json:"domain"`
			SampleCount         *int   `json:"sample_count"`
			NegotiationMeasured *bool  `json:"negotiation_measured"`
			RTTMS               *int64 `json:"rtt_ms"`
			Addresses           []struct {
				Address    string `json:"address"`
				Family     string `json:"family"`
				Origin     string `json:"origin"`
				MeasuredAt string `json:"measured_at"`
				Status     string `json:"status"`
				ConnectMS  *int64 `json:"connect_ms"`
				TLSMS      *int64 `json:"tls_ms"`
			} `json:"addresses"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if decoded.Scope != ScopeDeploymentHost {
		t.Fatalf("json scope = %q, want %q", decoded.Scope, ScopeDeploymentHost)
	}
	if _, err := time.Parse(time.RFC3339, decoded.ScannedAt); err != nil {
		t.Fatalf("scanned_at = %q, want RFC 3339: %v", decoded.ScannedAt, err)
	}
	for _, res := range decoded.Results {
		switch res.Domain {
		case scanFixtureDomain:
			if res.SampleCount == nil || *res.SampleCount != 1 {
				t.Fatalf("json sample_count for %s = %v, want 1", res.Domain, res.SampleCount)
			}
			if res.NegotiationMeasured == nil || !*res.NegotiationMeasured {
				t.Fatalf("json negotiation_measured for %s = %v, want true", res.Domain, res.NegotiationMeasured)
			}
			if res.RTTMS == nil {
				t.Fatalf("json rtt_ms for %s must be present for a completed handshake", res.Domain)
			}
			if len(res.Addresses) != 1 {
				t.Fatalf("json addresses for %s = %+v, want one", res.Domain, res.Addresses)
			}
			addr := res.Addresses[0]
			if addr.Address != scanFixtureAddress.String() || addr.Family != "ipv4" || addr.Origin != OriginDeploymentHost ||
				addr.Status != "ok" || addr.ConnectMS == nil || *addr.ConnectMS != 4 || addr.TLSMS == nil || *addr.TLSMS != 9 {
				t.Fatalf("json address observation = %+v", addr)
			}
			if _, err := time.Parse(time.RFC3339Nano, addr.MeasuredAt); err != nil {
				t.Fatalf("json measured_at = %q, want RFC 3339: %v", addr.MeasuredAt, err)
			}
		case scanFixtureUnresolved:
			if res.SampleCount != nil {
				t.Fatalf("json sample_count for %s = %d, want omitted for a never-probed candidate", res.Domain, *res.SampleCount)
			}
			if res.NegotiationMeasured == nil || *res.NegotiationMeasured {
				t.Fatalf("json negotiation_measured for %s = %v, want present false", res.Domain, res.NegotiationMeasured)
			}
			if res.RTTMS != nil {
				t.Fatalf("json rtt_ms for %s = %d, want omitted for a never-probed candidate", res.Domain, *res.RTTMS)
			}
			if len(res.Addresses) != 0 {
				t.Fatalf("json addresses for never-probed %s = %+v, want omitted", res.Domain, res.Addresses)
			}
		}
	}
}
