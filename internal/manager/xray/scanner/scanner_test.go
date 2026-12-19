package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// generateTestCertificateDetails creates an in-memory CA and server
// certificate valid for domain and 127.0.0.1, returning the CA certificate DER
// so script-based fixtures can trust it through the standard SSL_CERT_FILE.
func generateTestCertificateDetails(t *testing.T, domain string) (tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test CA",
		},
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

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate srv key: %v", err)
	}

	srvTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName: domain,
		},
		DNSNames:              []string{domain, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	srvBytes, err := x509.CreateCertificate(rand.Reader, srvTemplate, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create srv cert: %v", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{srvBytes},
		PrivateKey:  srvKey,
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return tlsCert, pool, caBytes
}

// generateTestCertificate generates an in-memory CA and server certificate
// valid for domain and 127.0.0.1, the fixture shape the tunneled-path tests
// consume.
func generateTestCertificate(t *testing.T, domain string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	certificate, pool, _ := generateTestCertificateDetails(t, domain)
	return certificate, pool
}

// generateTestCertificateCAFile writes the test CA certificate as PEM for the
// deployment helper's standard trust store override.
func generateTestCertificateCAFile(t *testing.T, domain string) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	certificate, pool, caDER := generateTestCertificateDetails(t, domain)
	path := filepath.Join(t.TempDir(), "test-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}
	return certificate, pool, path
}

func TestDeploymentScanWorkerPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			if domain == "nonexistent.domain.test" {
				return ResolveObservation{}, errCandidateDNS
			}
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			failed := deploymentConnectFailed(address, "tcp dial failed")
			return failed, nil
		},
	}
	report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency:        2,
		Timeout:            1 * time.Second,
		Inventory:          testInventory(t, scanFixtureDomain, "nonexistent.domain.test"),
		GeoDB:              scanFixtureGeoDB(),
		Deployment:         deployment,
		ObservationSamples: 1,
	})
	if err != nil {
		t.Fatalf("ScanSNI failed: %v", err)
	}

	if report.ServerIP != "127.0.0.1" {
		t.Errorf("expected server IP 127.0.0.1, got %q", report.ServerIP)
	}
	if report.Scope != ScopeDeploymentHost || report.Outcome != OutcomeFailed {
		t.Fatalf("scope/outcome = %q/%q, want deployment-host/failed", report.Scope, report.Outcome)
	}
	if len(report.Results) != 2 {
		t.Errorf("expected 2 results, got %d", len(report.Results))
	}

	for _, res := range report.Results {
		if res.Domain == "" {
			t.Errorf("expected non-empty domain")
		}
		if res.Status == "" {
			t.Errorf("expected non-empty status for domain %s", res.Domain)
		}
		if res.Domain == "nonexistent.domain.test" && !strings.Contains(res.Status, "dns_failed") && !strings.Contains(res.Status, "rejected") && !strings.Contains(res.Status, "tls_failed") {
			t.Errorf("expected failure status for nonexistent domain, got %s", res.Status)
		}
	}
}

func rankedResult(domain string, success, observations int, medianMS *int64) ScanResult {
	return ScanResult{
		Domain:              domain,
		Status:              "ok",
		Compatibility:       CompatibilityCompatible,
		ObservationCount:    observations,
		SuccessCount:        success,
		SuccessRate:         float64(success) / float64(observations),
		MedianMS:            medianMS,
		Country:             "US",
		ASN:                 13335,
		ProximityScore:      20,
		NegotiationMeasured: true,
		TLS13:               true,
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
	}
}

func TestRankScanResults_EvidenceOrderIsProximityIndependent(t *testing.T) {
	input := []ScanResult{
		{Domain: "z-failed.com", Status: "dns_failed"},
		{Domain: "b-failed.com", Status: "tls_failed"},
		{Domain: "a-failed.com", Status: "rejected_destination"},
		rankedResult("slower-full.example", 3, 3, int64Ptr(80)),
		rankedResult("faster-sample.example", 2, 3, int64Ptr(5)),
		rankedResult("same-rate-slow.example", 3, 3, int64Ptr(90)),
		rankedResult("same-rate-fast.example", 3, 3, int64Ptr(20)),
		rankedResult("tie-b.example", 3, 3, int64Ptr(20)),
		rankedResult("missing-duration.example", 3, 3, nil),
		func() ScanResult {
			r := rankedResult("partial.example", 3, 3, int64Ptr(1))
			r.Partial = true
			return r
		}(),
		func() ScanResult {
			r := rankedResult("missing-sample.example", 0, 0, nil)
			return r
		}(),
		// A nearby, high-proximity target with a worse observed rate must not
		// outrank a distant target with better observed evidence.
		func() ScanResult {
			r := rankedResult("local-low-rate.example", 1, 3, int64Ptr(2))
			r.ProximityScore = 100
			r.Country = "SE"
			return r
		}(),
	}

	RankScanResults(input)

	wantDomains := []string{
		"same-rate-fast.example",   // 3/3, median 20, deterministic tie by domain
		"tie-b.example",            // 3/3, median 20
		"slower-full.example",      // 3/3, median 80
		"same-rate-slow.example",   // 3/3, median 90
		"missing-duration.example", // 3/3, missing duration sorts after observed
		"faster-sample.example",    // 2/3 beats a faster failing target's latency
		"local-low-rate.example",   // 1/3 despite proximity score 100
		"missing-sample.example",   // ineligible: no sample, follows eligible rows
		"partial.example",          // ineligible: incomplete observation series
		"a-failed.com",
		"b-failed.com",
		"z-failed.com",
	}

	for i, want := range wantDomains {
		if input[i].Domain != want {
			t.Errorf("result[%d] = %q, want %q", i, input[i].Domain, want)
		}
	}
	for i, result := range input {
		wantRecommended := i == 0
		if result.Recommended != wantRecommended {
			t.Errorf("result[%d] %q recommended = %t, want %t", i, result.Domain, result.Recommended, wantRecommended)
		}
	}
	if input[0].ProximityScore >= input[6].ProximityScore {
		t.Fatalf("fixture must prove geography is not the order: winner score=%d low-rate score=%d", input[0].ProximityScore, input[6].ProximityScore)
	}
}
