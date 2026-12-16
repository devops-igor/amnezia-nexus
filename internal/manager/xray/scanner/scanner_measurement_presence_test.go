package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func int64Ptr(v int64) *int64 { return &v }

// startPinnedCurveServer starts a TLS 1.3/h2 loopback server with an explicit
// curve preference order. A server preferring P-256 but also supporting X25519
// makes the prober negotiate P-256 first and then retry with X25519 only.
func startPinnedCurveServer(t *testing.T, curves []tls.CurveID) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	certificate, rootCAs := generateTestCertificate(t, scanFixtureDomain)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates:     []tls.Certificate{certificate},
		NextProtos:       []string{"h2", "http/1.1"},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, rootCAs
}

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
		server, rootCAs := startScannerTLSServer(t, scanFixtureDomain)
		var dials int
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1,
			Timeout:     2 * time.Second,
			Inventory:   testInventory(t, scanFixtureDomain),
			LookupIP:    scanFixtureLookup,
			GeoDB:       scanFixtureGeoDB(),
			RootCAs:     rootCAs,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials++
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			},
		})
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 || report.Results[0].Status != "ok" {
			t.Fatalf("results = %+v, want one ok candidate", report.Results)
		}
		if dials != 1 {
			t.Fatalf("dial attempts = %d, want 1", dials)
		}
		if report.Results[0].SampleCount != 1 {
			t.Fatalf("sample_count = %d, want 1", report.Results[0].SampleCount)
		}
		if report.Results[0].RTTMS == nil {
			t.Fatal("a completed handshake must carry rtt_ms")
		}
		fields := rawFirstResult(t, report)
		if string(fields["sample_count"]) != "1" {
			t.Fatalf("wire sample_count = %s, want 1", fields["sample_count"])
		}
	})

	t.Run("curve retry counts both attempts", func(t *testing.T) {
		// A server offering only P-256 makes the prober negotiate P-256 on the
		// first handshake and then dial again with X25519 offered exclusively.
		// Both attempts were performed, even though the retry is rejected.
		server, rootCAs := startPinnedCurveServer(t, []tls.CurveID{tls.CurveP256})
		var dials int
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1,
			Timeout:     2 * time.Second,
			Inventory:   testInventory(t, scanFixtureDomain),
			LookupIP:    scanFixtureLookup,
			GeoDB:       scanFixtureGeoDB(),
			RootCAs:     rootCAs,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials++
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			},
		})
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 || report.Results[0].Status != "tls_failed" {
			t.Fatalf("results = %+v, want the P-256-only candidate rejected after the retry", report.Results)
		}
		if dials != 2 {
			t.Fatalf("dial attempts = %d, want 2 (initial P-256 handshake then X25519 retry)", dials)
		}
		if report.Results[0].SampleCount != 2 {
			t.Fatalf("sample_count = %d, want 2", report.Results[0].SampleCount)
		}
		fields := rawFirstResult(t, report)
		if string(fields["sample_count"]) != "2" {
			t.Fatalf("wire sample_count = %s, want 2", fields["sample_count"])
		}
	})

	t.Run("never probed candidate omits count", func(t *testing.T) {
		server, rootCAs := startScannerTLSServer(t, scanFixtureDomain)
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
			if res.Domain == scanFixtureRejected && res.SampleCount != nil {
				t.Fatalf("never-probed candidate sample_count = %d, want omitted", *res.SampleCount)
			}
		}
	})
}

func TestScanSNIWireNegotiationPresence(t *testing.T) {
	t.Run("tcp timeout reports no negotiation measurement", func(t *testing.T) {
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1,
			Timeout:     2 * time.Second,
			Inventory:   testInventory(t, scanFixtureDomain),
			LookupIP:    scanFixtureLookup,
			GeoDB:       scanFixtureGeoDB(),
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, context.DeadlineExceeded
			},
		})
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
			t.Fatal("a dial timeout must not report measured negotiation checks")
		}
		if res.RTTMS != nil {
			t.Fatalf("rtt_ms = %d, want absent when no handshake completed", *res.RTTMS)
		}
		if res.SampleCount != 1 {
			t.Fatalf("sample_count = %d, want 1 dial attempt performed", res.SampleCount)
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

	t.Run("completed incompatible handshake records observed false", func(t *testing.T) {
		server, rootCAs := startPinnedCurveServer(t, []tls.CurveID{tls.CurveP256})
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
			Concurrency: 1,
			Timeout:     2 * time.Second,
			Inventory:   testInventory(t, scanFixtureDomain),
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
		Scope:     "ssh_tunneled_proximity",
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
