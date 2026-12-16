package scanner

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestScanSNIReportCarriesMeasurementEvidence pins the two fields the deployment
// dialog needs to present scan evidence honestly: when the measurement was
// taken, and how many probes back each candidate. Both travel on the wire, so
// the test reads the marshalled report rather than only the Go struct.
func TestScanSNIReportCarriesMeasurementEvidence(t *testing.T) {
	server, rootCAs := startScannerTLSServer(t, scanFixtureDomain)

	before := time.Now().UTC().Add(-time.Second)
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, scanFixtureDomain, scanFixtureRejected),
		LookupIP:    scanFixtureLookup,
		GeoDB:       scanFixtureGeoDB(),
		RootCAs:     rootCAs,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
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
	if okRes.RTTMS == nil {
		t.Fatal("ok result must carry the observed handshake duration")
	}

	rejected, rejectedFound := byDomain[scanFixtureRejected]
	if !rejectedFound || rejected.Status != "rejected_geo_mismatch" {
		t.Fatalf("rejected candidate = %+v, want a geo rejection", rejected)
	}
	if rejected.SampleCount != 0 {
		t.Fatalf("rejected candidate SampleCount = %d, want 0 (never probed)", rejected.SampleCount)
	}
	if rejected.NegotiationMeasured {
		t.Fatal("never-probed candidate must not claim measured negotiation")
	}
	if rejected.RTTMS != nil {
		t.Fatal("never-probed candidate must not carry a duration")
	}
	if strings.TrimSpace(rejected.Reason) == "" {
		t.Fatal("rejected candidate must carry its rejection reason")
	}

	// The JSON shape the API returns is what the dialog reads: a timestamp
	// string, explicit negotiation presence, an observed duration and a
	// per-candidate probe-attempt count, absent for a never-probed row.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded struct {
		ScannedAt string `json:"scanned_at"`
		Results   []struct {
			Domain              string `json:"domain"`
			SampleCount         *int   `json:"sample_count"`
			NegotiationMeasured *bool  `json:"negotiation_measured"`
			RTTMS               *int64 `json:"rtt_ms"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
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
		case scanFixtureRejected:
			if res.SampleCount != nil {
				t.Fatalf("json sample_count for %s = %d, want omitted for a never-probed candidate", res.Domain, *res.SampleCount)
			}
			if res.NegotiationMeasured == nil || *res.NegotiationMeasured {
				t.Fatalf("json negotiation_measured for %s = %v, want present false", res.Domain, res.NegotiationMeasured)
			}
			if res.RTTMS != nil {
				t.Fatalf("json rtt_ms for %s = %d, want omitted for a never-probed candidate", res.Domain, *res.RTTMS)
			}
		}
	}
}
