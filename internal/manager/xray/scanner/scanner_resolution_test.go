package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

type getentSSHStub struct {
	ssh.SSHClient
	cmd    string
	out    string
	errOut string
	code   int
	err    error
}

func (s *getentSSHStub) RunCommand(_ context.Context, cmd string) (string, string, int, error) {
	s.cmd = cmd
	return s.out, s.errOut, s.code, s.err
}

// TestScanSNIRecordsDeploymentResolvedAddressSet proves the scan records the
// candidate's resolved IPv4 set and probes the first address of that set when a
// deployment-host resolver is supplied.
func TestScanSNIRecordsDeploymentResolvedAddressSet(t *testing.T) {
	const domain = "dep-resolved.example.net"
	server, rootCAs := startScannerTLSServer(t, domain)
	geoDB := geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x7F000001, EndIP: 0x7F000001, ASN: 13335, Country: [2]byte{'U', 'S'}},
		{StartIP: 0xC0000209, EndIP: 0xC000020A, ASN: 13335, Country: [2]byte{'U', 'S'}}, // 192.0.2.9-10
	})

	var resolvedHost string
	dialedAddr := make(chan string, 1)
	report, err := ScanSNI(context.Background(), "127.0.0.1", ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Domains:     []string{domain},
		GeoDB:       geoDB,
		RootCAs:     rootCAs,
		ResolveDomain: func(_ context.Context, host string) ([]net.IP, error) {
			resolvedHost = host
			return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.9"), net.ParseIP("192.0.2.10")}, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case dialedAddr <- addr:
			default:
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	if resolvedHost != domain {
		t.Fatalf("deployment resolver called for %q, want %q", resolvedHost, domain)
	}
	if len(report.Results) != 1 {
		t.Fatalf("results = %+v, want one result", report.Results)
	}
	result := report.Results[0]
	if result.Status != "ok" {
		t.Fatalf("result = %+v, want ok", result)
	}
	if got := strings.Join(result.ResolvedIPs, ","); got != "192.0.2.9,192.0.2.10" {
		t.Fatalf("ResolvedIPs = %v, want sorted deduplicated [192.0.2.9 192.0.2.10]", result.ResolvedIPs)
	}
	select {
	case addr := <-dialedAddr:
		if addr != "192.0.2.9:443" {
			t.Fatalf("probe dialed %q, want the first sorted resolved address 192.0.2.9:443", addr)
		}
	default:
		t.Fatal("probe did not use the deployment resolver's first address")
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(raw), `"resolved_ips":["192.0.2.9","192.0.2.10"]`) {
		t.Fatalf("wire report does not carry the resolved address set: %s", raw)
	}
}

// TestScanSNIDNSFailureCarriesNoResolvedIPs is the negative control: a
// deployment-host resolution failure is a dns_failed result with no address set.
func TestScanSNIDNSFailureCarriesNoResolvedIPs(t *testing.T) {
	report, err := ScanSNI(context.Background(), "127.0.0.1", ScannerOptions{
		Concurrency: 1,
		Timeout:     time.Second,
		Domains:     []string{"missing.example.net"},
		ResolveDomain: func(context.Context, string) ([]net.IP, error) {
			return nil, errors.New("resolve missing.example.net on deployment host: resolver exited 2")
		},
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	result := report.Results[0]
	if result.Status != "dns_failed" {
		t.Fatalf("status = %q, want dns_failed", result.Status)
	}
	if len(result.ResolvedIPs) != 0 {
		t.Fatalf("ResolvedIPs = %v, want absent on resolution failure", result.ResolvedIPs)
	}
}

// TestResolveOnHostParsesGetentIPv4 pins the deployment-host resolver: it uses
// getent ahostsv4 over SSH, returns the sorted deduplicated IPv4 set and never
// puts remote stderr into its error.
func TestResolveOnHostParsesGetentIPv4(t *testing.T) {
	t.Run("parses and sorts deduplicated IPv4 addresses", func(t *testing.T) {
		stub := &getentSSHStub{out: "10.0.0.9 STREAM example.com\n10.0.0.2 STREAM example.com\n10.0.0.9 DGRAM example.com\n2001:db8::1 STREAM example.com\n"}
		ips, err := ResolveOnHost(stub)(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("ResolveOnHost: %v", err)
		}
		if got := strings.Join(ipv4Strings(ips), ","); got != "10.0.0.2,10.0.0.9" {
			t.Fatalf("resolved = %q, want sorted deduplicated IPv4", got)
		}
		if stub.cmd != "getent ahostsv4 'example.com'" {
			t.Fatalf("command = %q, want shell-escaped getent ahostsv4", stub.cmd)
		}
	})

	t.Run("nonzero exit is an error without remote stderr", func(t *testing.T) {
		stub := &getentSSHStub{errOut: "SYNTHETIC_REMOTE_MARKER_1043", code: 2}
		_, err := ResolveOnHost(stub)(context.Background(), "example.com")
		if err == nil {
			t.Fatal("expected an error for a nonzero resolver exit")
		}
		if !strings.Contains(err.Error(), "resolver exited 2") {
			t.Fatalf("error = %q, want resolver exit code", err.Error())
		}
		if strings.Contains(err.Error(), "SYNTHETIC_REMOTE_MARKER_1043") {
			t.Fatalf("error carried remote stderr: %q", err.Error())
		}
	})

	t.Run("empty output is an error", func(t *testing.T) {
		stub := &getentSSHStub{}
		_, err := ResolveOnHost(stub)(context.Background(), "example.com")
		if err == nil || !strings.Contains(err.Error(), "no IPv4 address") {
			t.Fatalf("error = %v, want no IPv4 address", err)
		}
	})

	t.Run("nil client is refused", func(t *testing.T) {
		_, err := ResolveOnHost(nil)(context.Background(), "example.com")
		if err == nil || !strings.Contains(err.Error(), "no SSH client") {
			t.Fatalf("error = %v, want no SSH client", err)
		}
	})
}
