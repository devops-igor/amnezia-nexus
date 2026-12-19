package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
)

func startScannerTLSServer(t *testing.T, domain string) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	certificate, rootCAs := generateTestCertificate(t, domain)
	return startScannerTLSServerWithCert(t, certificate, []string{"h2", "http/1.1"}), rootCAs
}

func startScannerTLSServerWithCert(t *testing.T, certificate tls.Certificate, nextProtos []string) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   nextProtos,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestProbeTLSH2UsesDialContext(t *testing.T) {
	const domain = "remote-probe.test"
	server, rootCAs := startScannerTLSServer(t, domain)
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("Atoi: %v", err)
	}

	dialedAddr := make(chan string, 1)
	result := ProbeTLSH2(context.Background(), domain, ProbeOptions{
		Timeout:  2 * time.Second,
		RootCAs:  rootCAs,
		TargetIP: net.ParseIP(host),
		Port:     port,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr <- addr
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if result.Error != "" {
		t.Fatalf("ProbeTLSH2: %s", result.Error)
	}
	select {
	case addr := <-dialedAddr:
		if addr != server.Listener.Addr().String() {
			t.Fatalf("dialed address = %q, want %q", addr, server.Listener.Addr())
		}
	default:
		t.Fatal("custom DialContext was not used")
	}
}

func TestScanSNIRemoteDialContextScope(t *testing.T) {
	server, rootCAs := startScannerTLSServer(t, scanFixtureDomain)

	dialedAddr := make(chan string, 1)
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, scanFixtureDomain),
		LookupIP:    scanFixtureLookup,
		GeoDB:       scanFixtureGeoDB(),
		RootCAs:     rootCAs,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr <- addr
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	if report.Scope != "ssh_tunneled_proximity" {
		t.Fatalf("scope = %q, want ssh_tunneled_proximity", report.Scope)
	}
	if report.Outcome != OutcomeMeasured {
		t.Fatalf("outcome = %s, want measured", report.Outcome)
	}
	if len(report.Results) != 1 || report.Results[0].Status != "ok" {
		t.Fatalf("results = %+v, want one successful probe", report.Results)
	}
	select {
	case addr := <-dialedAddr:
		if want := netip.AddrPortFrom(scanFixtureAddress, 443).String(); addr != want {
			t.Fatalf("candidate dial address = %q, want %s", addr, want)
		}
	default:
		t.Fatal("remote DialContext was not used")
	}
}

// The deployment-host measurement path observes the deployment resolver answer
// natively: a resolution answer different from any panel-side fixture is the one
// measured, and the report names the native deployment scope rather than a
// tunneled total.
func TestScanSNIDeploymentHostScope(t *testing.T) {
	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			if domain != scanFixtureDomain {
				t.Errorf("unexpected resolve domain %q", domain)
			}
			return answerObservation([]netip.Addr{netip.MustParseAddr("2600::9")}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			if address != netip.MustParseAddr("2600::9") {
				t.Errorf("measure address = %s, want the deployment answer 2600::9", address)
			}
			return deploymentOK(address, 5, 7), nil
		},
	}
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, scanFixtureDomain),
		GeoDB:       geodb.NewGeoDBFromRanges(nil),
		Deployment:  deployment,
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	if report.Scope != ScopeDeploymentHost {
		t.Fatalf("scope = %q, want %q", report.Scope, ScopeDeploymentHost)
	}
	if report.Outcome != OutcomeMeasured || len(report.Results) != 1 || report.Results[0].Status != "ok" {
		t.Fatalf("results = %+v, want one successful probe", report.Results)
	}
	if got := strings.Join(report.Results[0].ResolvedIPs, ","); got != "2600::9" {
		t.Fatalf("ResolvedIPs = %q, want the deployment resolver answer 2600::9", got)
	}
	// Successful next-fastest observed addresses are only reported; the
	// measured deployment resolver answer is the only address tested, once
	// per bounded observation sample.
	got := deployment.measuredAddresses()
	if len(got) == 0 || len(got) != observationSamples {
		t.Fatalf("measured addresses = %v, want %d bounded observations of the deployment resolver answer", got, observationSamples)
	}
	for _, address := range got {
		if address != netip.MustParseAddr("2600::9") {
			t.Fatalf("measured address = %s, want the deployment resolver answer 2600::9", address)
		}
		if address == scanFixtureAddress {
			t.Fatal("the old panel-side fixture address was measured instead of the deployment resolver answer")
		}
	}
	if report.Results[0].Addresses[0].Origin != OriginDeploymentHost {
		t.Fatalf("observation origin = %q, want %q", report.Results[0].Addresses[0].Origin, OriginDeploymentHost)
	}
}

func TestDeploymentCommandEscapesAndPinsArguments(t *testing.T) {
	command := deploymentCommand("measure", "measured.example.test", "2600::9", "443", "2500")
	want := "python3 - measure 'measured.example.test' '2600::9' '443' '2500'"
	if command != want {
		t.Fatalf("deploymentCommand = %q, want %q", command, want)
	}
	hostile := deploymentCommand("resolve", "bad'; rm -rf /")
	if strings.Contains(hostile, " rm -rf") && !strings.Contains(hostile, `'\''`) {
		t.Fatalf("hostile argument was not shell-escaped: %q", hostile)
	}
	if !strings.Contains(hostile, `'bad'\''; rm -rf /'`) {
		t.Fatalf("hostile argument escaping = %q", hostile)
	}
}
