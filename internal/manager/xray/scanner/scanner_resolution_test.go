package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// dnsCommandSSHStub answers the deployment-host resolver probe and each
// family-specific lookup from a per-command table, recording every command it
// was asked to run.
type dnsCommandSSHStub struct {
	ssh.SSHClient
	mu       sync.Mutex
	commands []string
	replies  map[string]dnsCommandReply
}

type dnsCommandReply struct {
	out    string
	errOut string
	code   int
	err    error
}

func (s *dnsCommandSSHStub) RunCommand(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, cmd)
	reply, ok := s.replies[cmd]
	if !ok {
		return "", "", 127, nil
	}
	return reply.out, reply.errOut, reply.code, reply.err
}

func (s *dnsCommandSSHStub) issued() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// hostLookupReplies builds the reply table for a deployment host whose
// status-capable utility is host(1).
func hostLookupReplies(host, v4Out string, v4Code int, v6Out string, v6Code int) map[string]dnsCommandReply {
	return map[string]dnsCommandReply{
		hostResolverProbeCommand: {out: "/usr/bin/host\n"},
		hostFamilyLookupCommand(hostResolverToolHost, host, addressFamilyV4): {out: v4Out, code: v4Code},
		hostFamilyLookupCommand(hostResolverToolHost, host, addressFamilyV6): {out: v6Out, code: v6Code},
	}
}

// recordingDialer records every candidate dial address and routes each
// resolved endpoint to a controlled local TLS server.
type recordingDialer struct {
	mu     sync.Mutex
	dialed []string
	routes map[string]string
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	d.mu.Unlock()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	target, ok := d.routes[host]
	if !ok {
		return nil, fmt.Errorf("controlled fixture has no route for %s", host)
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

func (d *recordingDialer) snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dialed...)
}

func resolverFor(answer []string) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) {
		ips := make([]net.IP, 0, len(answer))
		for _, raw := range answer {
			ips = append(ips, net.ParseIP(raw))
		}
		return ips, nil
	}
}

func multiAddressGeoDB() *geodb.GeoDB {
	return geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x7F000001, EndIP: 0x7F000001, ASN: 13335, Country: [2]byte{'U', 'S'}},
		{StartIP: 0xC0000209, EndIP: 0xC000020A, ASN: 13335, Country: [2]byte{'U', 'S'}}, // 192.0.2.9-10
	})
}

// TestScanSNIRecordsDeploymentResolvedAddressSet proves the scan records the
// candidate's full resolved IPv4/IPv6 address set and probes every address in
// it, regardless of resolver answer order or duplicates.
func TestScanSNIRecordsDeploymentResolvedAddressSet(t *testing.T) {
	const domain = "dep-resolved.example.net"
	server, rootCAs := startScannerTLSServer(t, domain)
	geoDB := multiAddressGeoDB()

	answers := [][]string{
		{"192.0.2.10", "192.0.2.9", "192.0.2.10", "2001:db8::20"},
		{"2001:db8::20", "192.0.2.9", "192.0.2.9", "192.0.2.10"},
	}
	wantDialed := []string{"192.0.2.9:443", "192.0.2.10:443", "[2001:db8::20]:443"}
	for _, answer := range answers {
		var resolvedHost string
		dialer := &recordingDialer{routes: map[string]string{
			"192.0.2.9":    server.Listener.Addr().String(),
			"192.0.2.10":   server.Listener.Addr().String(),
			"2001:db8::20": server.Listener.Addr().String(),
		}}
		report, err := ScanSNI(context.Background(), "127.0.0.1", ScannerOptions{
			Concurrency: 1,
			Timeout:     2 * time.Second,
			Domains:     []string{domain},
			GeoDB:       geoDB,
			RootCAs:     rootCAs,
			ResolveDomain: func(_ context.Context, host string) ([]net.IP, error) {
				resolvedHost = host
				return resolverFor(answer)(context.Background(), host)
			},
			DialContext: dialer.dial,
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
			t.Fatalf("result (answer %v) = %+v, want ok", answer, result)
		}
		if got := strings.Join(result.ResolvedIPs, ","); got != "192.0.2.9,192.0.2.10,2001:db8::20" {
			t.Fatalf("ResolvedIPs = %v, want sorted deduplicated [192.0.2.9 192.0.2.10 2001:db8::20]", result.ResolvedIPs)
		}
		if got := strings.Join(dialer.snapshot(), ","); got != strings.Join(wantDialed, ",") {
			t.Fatalf("dialed = %v, want every resolved endpoint %v", dialer.snapshot(), wantDialed)
		}
		if result.SampleCount != len(wantDialed) {
			t.Fatalf("SampleCount = %d, want %d (one probe per resolved endpoint)", result.SampleCount, len(wantDialed))
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		if !strings.Contains(string(raw), `"resolved_ips":["192.0.2.9","192.0.2.10","2001:db8::20"]`) {
			t.Fatalf("wire report does not carry the resolved address set: %s", raw)
		}
	}
}

// TestScanSNIFailsWhenAnyResolvedAddressIsIncompatible proves a compatible
// first address cannot conceal an incompatible non-first address, independent
// of resolver answer order and duplicates.
func TestScanSNIFailsWhenAnyResolvedAddressIsIncompatible(t *testing.T) {
	const domain = "dual-endpoint.example.net"
	cert, rootCAs := generateTestCertificate(t, domain)
	good := startScannerTLSServerWithCert(t, cert, []string{"h2", "http/1.1"})
	bad := startScannerTLSServerWithCert(t, cert, []string{"http/1.1"})
	geoDB := multiAddressGeoDB()

	answers := [][]string{
		{"192.0.2.9", "192.0.2.10"},
		{"192.0.2.10", "192.0.2.9", "192.0.2.10"},
	}
	var firstReason string
	for i, answer := range answers {
		dialer := &recordingDialer{routes: map[string]string{
			"192.0.2.9":  good.Listener.Addr().String(),
			"192.0.2.10": bad.Listener.Addr().String(),
		}}
		report, err := ScanSNI(context.Background(), "127.0.0.1", ScannerOptions{
			Concurrency:   1,
			Timeout:       2 * time.Second,
			Domains:       []string{domain},
			GeoDB:         geoDB,
			RootCAs:       rootCAs,
			ResolveDomain: resolverFor(answer),
			DialContext:   dialer.dial,
		})
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		result := report.Results[0]
		if result.Status != "tls_failed" {
			t.Fatalf("result (answer %v) = %+v, want tls_failed for the incompatible endpoint", answer, result)
		}
		for _, want := range []string{"192.0.2.10", "ALPN"} {
			if !strings.Contains(result.Reason, want) {
				t.Fatalf("reason = %q, want it to name %q", result.Reason, want)
			}
		}
		if len(result.ResolvedIPs) != 2 {
			t.Fatalf("ResolvedIPs = %v, want both resolved addresses", result.ResolvedIPs)
		}
		if got := strings.Join(dialer.snapshot(), ","); got != "192.0.2.9:443,192.0.2.10:443" {
			t.Fatalf("dialed = %q, want both endpoints probed in canonical order", got)
		}
		if i == 0 {
			firstReason = result.Reason
		} else if result.Reason != firstReason {
			t.Fatalf("reason depends on resolver order: %q vs %q", firstReason, result.Reason)
		}
	}
}

// TestScanSNIGeoFilterStaysDiscoveryOnly proves the geographic filter still
// rejects an out-of-region discovery candidate before probing, while the same
// resolution/TLS path with SkipGeoFilter lets deployment revalidation measure
// the compatible target.
func TestScanSNIGeoFilterStaysDiscoveryOnly(t *testing.T) {
	const domain = "nonlocal.example.net"
	server, rootCAs := startScannerTLSServer(t, domain)
	geoDB := geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0xC0000209, EndIP: 0xC0000209, ASN: 64512, Country: [2]byte{'D', 'E'}}, // 192.0.2.9 candidate
		{StartIP: 0xC6336405, EndIP: 0xC6336405, ASN: 64513, Country: [2]byte{'U', 'S'}}, // 198.51.100.5 server
	})
	answer := []string{"192.0.2.9"}

	discoveryDialer := &recordingDialer{routes: map[string]string{"192.0.2.9": server.Listener.Addr().String()}}
	discovery, err := ScanSNI(context.Background(), "198.51.100.5", ScannerOptions{
		Concurrency:   1,
		Timeout:       2 * time.Second,
		Domains:       []string{domain},
		GeoDB:         geoDB,
		RootCAs:       rootCAs,
		ResolveDomain: resolverFor(answer),
		DialContext:   discoveryDialer.dial,
	})
	if err != nil {
		t.Fatalf("ScanSNI (discovery): %v", err)
	}
	if discovery.Results[0].Status != "rejected_geo_mismatch" {
		t.Fatalf("discovery status = %q, want rejected_geo_mismatch (unchanged discovery filter)", discovery.Results[0].Status)
	}
	if len(discoveryDialer.snapshot()) != 0 {
		t.Fatalf("geo-rejected discovery candidate must not be probed; dialed %v", discoveryDialer.snapshot())
	}

	revalidationDialer := &recordingDialer{routes: map[string]string{"192.0.2.9": server.Listener.Addr().String()}}
	revalidation, err := ScanSNI(context.Background(), "198.51.100.5", ScannerOptions{
		Concurrency:   1,
		Timeout:       2 * time.Second,
		Domains:       []string{domain},
		GeoDB:         geoDB,
		RootCAs:       rootCAs,
		ResolveDomain: resolverFor(answer),
		DialContext:   revalidationDialer.dial,
		SkipGeoFilter: true,
	})
	if err != nil {
		t.Fatalf("ScanSNI (revalidation): %v", err)
	}
	if revalidation.Results[0].Status != "ok" {
		t.Fatalf("revalidation status = %q (%s), want ok once geography is not a veto", revalidation.Results[0].Status, revalidation.Results[0].Reason)
	}
	if got := strings.Join(revalidationDialer.snapshot(), ","); got != "192.0.2.9:443" {
		t.Fatalf("revalidation dialed = %q, want the resolved endpoint", got)
	}
}

// TestCanonicalIPStringsNormalizesAndOrders pins the single normalization used
// for scan results and evidence comparison: mixed families, duplicates,
// expanded IPv6 spellings, IPv4-mapped IPv6 and non-IP entries.
func TestCanonicalIPStringsNormalizesAndOrders(t *testing.T) {
	got := CanonicalIPStrings([]string{
		"2001:db8::2",
		"10.0.0.9",
		"::ffff:10.0.0.2",
		"10.0.0.9",
		"2001:0db8:0:0:0:0:0:2",
		"not-an-ip",
		" 10.0.0.2 ",
	})
	if want := "10.0.0.2,10.0.0.9,2001:db8::2"; strings.Join(got, ",") != want {
		t.Fatalf("CanonicalIPStrings = %v, want %s", got, want)
	}
	if got := CanonicalIPStrings(nil); len(got) != 0 {
		t.Fatalf("CanonicalIPStrings(nil) = %v, want empty", got)
	}
}

// TestProbeFailureReasonNamesEachIncompatibility keeps the reason vocabulary
// each incompatible observation maps to covered independently of ProbeTLSH2.
func TestProbeFailureReasonNamesEachIncompatibility(t *testing.T) {
	tests := []struct {
		name  string
		probe ProbeResult
		want  string
	}{
		{name: "probe error is preserved", probe: ProbeResult{Error: "tcp dial failed: refused"}, want: "tcp dial failed: refused"},
		{name: "missing TLS 1.3", probe: ProbeResult{}, want: "requires TLS 1.3"},
		{name: "missing X25519", probe: ProbeResult{TLS13: true}, want: "requires X25519 key exchange"},
		{name: "missing ALPN h2", probe: ProbeResult{TLS13: true, X25519: true, ALPN: "http/1.1"}, want: "requires ALPN h2 negotiation"},
		{name: "other incompatible handshake", probe: ProbeResult{TLS13: true, X25519: true, ALPN: "h2"}, want: "incompatible TLS configuration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := probeFailureReason(tt.probe); got != tt.want {
				t.Fatalf("probeFailureReason(%+v) = %q, want %q", tt.probe, got, tt.want)
			}
		})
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

// dnsRecord renders one verbose-format record line in the shape `host -v` and
// dig print: owner, TTL, class, type and rdata.
func dnsRecord(owner, recordType, value string) string {
	return strings.TrimSuffix(owner, ".") + ".	60	IN	" + recordType + "	" + value
}

func dnsSOA(zone string) string {
	return dnsRecord(zone, "SOA", "ns."+zone+". hostmaster."+zone+". 1 7200 900 1209600 86400")
}

func dnsNS(zone string) string {
	return dnsRecord(zone, "NS", "ns1."+zone+".")
}

// verboseReply renders one resolver reply with its header, flags and the answer
// and authority sections, the shape `host -v` and dig print.
func verboseReply(family addressFamily, status, flags string, answers, authority []string) string {
	var b strings.Builder
	b.WriteString(";; ->>HEADER<<- opcode: QUERY, status: " + status + ", id: 4242\n")
	b.WriteString(";; flags: " + flags + "; QUERY: 1, ANSWER: " + strconv.Itoa(len(answers)) +
		", AUTHORITY: " + strconv.Itoa(len(authority)) + ", ADDITIONAL: 0\n\n")
	b.WriteString(";; QUESTION SECTION:\n;query.example.			IN	" + string(family) + "\n\n")
	if len(answers) > 0 {
		b.WriteString(";; ANSWER SECTION:\n" + strings.Join(answers, "\n") + "\n\n")
	}
	if len(authority) > 0 {
		b.WriteString(";; AUTHORITY SECTION:\n" + strings.Join(authority, "\n") + "\n\n")
	}
	return b.String()
}

// hostVerboseReply renders one `host -v` reply, including the Trying and
// Received lines BIND prints around the sections.
func hostVerboseReply(domain string, family addressFamily, status string, answers, authority []string) string {
	return "Trying \"" + domain + "\"\n" +
		verboseReply(family, status, "qr rd ra", answers, authority) +
		"Received 61 bytes from 127.0.0.53#53 in 18 ms\n"
}

// TestParseFamilyObservationClassifiesTerminalAnswers pins the reply
// classification at the parser boundary: a terminal positive answer, a proven
// terminal negative answer (with or without an alias chain), and every
// unfinished shape that must refuse instead of reading as an empty family.
func TestParseFamilyObservationClassifiesTerminalAnswers(t *testing.T) {
	const zone = "example.com"
	const aaaa = addressFamilyV6
	tests := []struct {
		name    string
		family  addressFamily
		stdout  string
		code    int
		wantIPs string
		wantErr string
	}{
		{
			name:    "terminal A answer",
			family:  addressFamilyV4,
			stdout:  verboseReply(addressFamilyV4, "NOERROR", "qr rd ra", []string{dnsRecord(zone, "A", "192.0.2.9")}, nil),
			wantIPs: "192.0.2.9",
		},
		{
			name:   "terminal negative answer with SOA",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
		},
		{
			name:   "terminal negative answer at the end of an alias chain",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net.")}, []string{dnsSOA("example.net")}),
		},
		{
			name:   "alias chain to a terminal positive answer",
			family: addressFamilyV4,
			stdout: verboseReply(addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net."), dnsRecord("target.example.net", "A", "192.0.2.9")}, nil),
			wantIPs: "192.0.2.9",
		},
		{
			name:    "delegation with NS authority is not a negative answer",
			family:  aaaa,
			stdout:  verboseReply(aaaa, "NOERROR", "qr rd", nil, []string{dnsNS(zone)}),
			wantErr: "delegation (NS)",
		},
		{
			name:    "delegation authority refuses even beside a SOA",
			family:  aaaa,
			stdout:  verboseReply(aaaa, "NOERROR", "qr rd", nil, []string{dnsSOA(zone), dnsNS(zone)}),
			wantErr: "delegation (NS)",
		},
		{
			name:   "alias chain without a terminal answer refuses",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net.")}, nil),
			wantErr: "alias chain has no terminal answer",
		},
		{
			name:    "empty answer without SOA proof refuses",
			family:  aaaa,
			stdout:  verboseReply(aaaa, "NOERROR", "qr rd ra", nil, nil),
			wantErr: "no terminal negative answer",
		},
		{
			name:    "truncated reply refuses even with an answer",
			family:  addressFamilyV4,
			stdout:  verboseReply(addressFamilyV4, "NOERROR", "qr rd ra tc", []string{dnsRecord(zone, "A", "192.0.2.9")}, nil),
			wantErr: "truncated",
		},
		{
			name:    "non-NOERROR status refuses",
			family:  aaaa,
			stdout:  verboseReply(aaaa, "SERVFAIL", "qr rd ra", nil, []string{dnsSOA(zone)}),
			wantErr: "status SERVFAIL",
		},
		{
			name:    "non-zero exit refuses",
			family:  aaaa,
			stdout:  "Host example.com not found: 2(SERVFAIL)\n",
			code:    1,
			wantErr: "resolver exited 1",
		},
		{
			name:    "output without a header refuses",
			family:  aaaa,
			stdout:  "example.com has no AAAA record\n",
			wantErr: "no DNS response",
		},
		{
			name:    "header without a status refuses",
			family:  aaaa,
			stdout:  ";; ->>HEADER<<- opcode: QUERY, id: 7\n",
			wantErr: "no DNS status",
		},
		{
			name:   "unexpected record type in the answer refuses",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "TXT", `"text"`)}, []string{dnsSOA(zone)}),
			wantErr: "unexpected TXT record",
		},
		{
			name:   "answer record of the other family refuses",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "AAAA", "192.0.2.9")}, nil),
			wantErr: "unrecognized AAAA answer",
		},
		{
			name:   "malformed answer record refuses",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				[]string{"truncated-record"}, []string{dnsSOA(zone)}),
			wantErr: "unrecognized answer record",
		},
		{
			name:   "malformed authority record refuses",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra",
				nil, []string{"not-a-record"}),
			wantErr: "unrecognized authority record",
		},
		{
			name:   "the final reply block is the one classified",
			family: aaaa,
			stdout: verboseReply(aaaa, "SERVFAIL", "qr rd ra", nil, nil) +
				verboseReply(aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
		},
		{
			name:   "an earlier terminal block does not hide the final referral",
			family: aaaa,
			stdout: verboseReply(aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}) +
				verboseReply(aaaa, "NOERROR", "qr rd", nil, []string{dnsNS(zone)}),
			wantErr: "delegation (NS)",
		},
		{
			name:   "OPT pseudosection and comments are ignored",
			family: aaaa,
			stdout: ";; Got answer:\n" + verboseReply(aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}) +
				";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := parseFamilyObservation(tt.family, tt.stdout, tt.code)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to name %q", err, tt.wantErr)
				}
				if len(ips) != 0 {
					t.Fatalf("ips = %v, want none on a refusal", ipStrings(ips))
				}
				return
			}
			if err != nil {
				t.Fatalf("parseFamilyObservation: %v", err)
			}
			if got := strings.Join(ipStrings(ips), ","); got != tt.wantIPs {
				t.Fatalf("ips = %q, want %q", got, tt.wantIPs)
			}
		})
	}
}

// TestResolveOnHostReportsEachAddressFamilySeparately pins the deployment-host
// resolver: each address family is observed with its own resolver status and
// reply sections, so a terminal positive or proven terminal negative passes
// while a delegation, an unfinished alias chain or a failed lookup refuses
// instead of approximating an empty family.
func TestResolveOnHostReportsEachAddressFamilySeparately(t *testing.T) {
	const domain = "example.com"

	t.Run("reports both families sorted and deduplicated", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{
				dnsRecord(domain, "A", "10.0.0.9"),
				dnsRecord(domain, "A", "10.0.0.2"),
				dnsRecord(domain, "A", "10.0.0.9"),
			}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", []string{
				dnsRecord(domain, "AAAA", "2001:db8::2"),
				dnsRecord(domain, "AAAA", "2001:db8::1"),
			}, nil), 0)}
		ips, err := ResolveOnHost(stub)(context.Background(), domain)
		if err != nil {
			t.Fatalf("ResolveOnHost: %v", err)
		}
		if got := strings.Join(ipStrings(ips), ","); got != "10.0.0.2,10.0.0.9,2001:db8::1,2001:db8::2" {
			t.Fatalf("resolved = %q, want sorted deduplicated IPv4 and IPv6", got)
		}
		want := []string{
			"command -v host 2>/dev/null || command -v dig 2>/dev/null || echo none",
			"LC_ALL=C host -v -t A 'example.com'",
			"LC_ALL=C host -v -t AAAA 'example.com'",
		}
		if got := strings.Join(stub.issued(), "\n"); got != strings.Join(want, "\n") {
			t.Fatalf("commands =\n%s\nwant\n%s", got, strings.Join(want, "\n"))
		}
	})

	t.Run("A answer with proven AAAA NODATA is a complete A-only observation", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", nil, []string{dnsSOA(domain)}), 0)}
		ips, err := ResolveOnHost(stub)(context.Background(), domain)
		if err != nil {
			t.Fatalf("ResolveOnHost: %v", err)
		}
		if got := strings.Join(ipStrings(ips), ","); got != "192.0.2.9" {
			t.Fatalf("resolved = %q, want the A answer", got)
		}
	})

	t.Run("CNAME-fronted A answer with terminal AAAA NODATA is complete", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{
				dnsRecord(domain, "CNAME", "target.example.net."),
				dnsRecord("target.example.net", "A", "192.0.2.9"),
			}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR",
				[]string{dnsRecord(domain, "CNAME", "target.example.net.")}, []string{dnsSOA("example.net")}), 0)}
		ips, err := ResolveOnHost(stub)(context.Background(), domain)
		if err != nil {
			t.Fatalf("ResolveOnHost: %v", err)
		}
		if got := strings.Join(ipStrings(ips), ","); got != "192.0.2.9" {
			t.Fatalf("resolved = %q, want the aliased A answer", got)
		}
	})

	t.Run("AAAA answer with proven A NODATA is a complete IPv6-only observation", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", nil, []string{dnsSOA(domain)}), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", []string{dnsRecord(domain, "AAAA", "2001:db8::20")}, nil), 0)}
		ips, err := ResolveOnHost(stub)(context.Background(), domain)
		if err != nil {
			t.Fatalf("ResolveOnHost: %v", err)
		}
		if got := strings.Join(ipStrings(ips), ","); got != "2001:db8::20" {
			t.Fatalf("resolved = %q, want the AAAA answer", got)
		}
	})

	t.Run("A answer with a failed AAAA lookup refuses", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			"Host "+domain+" not found: 2(SERVFAIL)\n", 1)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("a failed AAAA lookup must refuse: the A answer does not cover the IPv6 family")
		}
		for _, want := range []string{"IPv6 (AAAA)", "resolver exited 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
		if cmds := stub.issued(); len(cmds) != 3 {
			t.Fatalf("commands = %v, want probe plus both family lookups", cmds)
		}
	})

	t.Run("AAAA answer with a failed A lookup refuses", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			"Host "+domain+" not found: 2(SERVFAIL)\n", 1,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", []string{dnsRecord(domain, "AAAA", "2001:db8::20")}, nil), 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("a failed A lookup must refuse")
		}
		for _, want := range []string{"IPv4 (A)", "resolver exited 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
	})

	t.Run("an AAAA delegation refuses instead of reading as an empty family", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", nil, []string{dnsNS("example.com")}), 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("a delegation is not a terminal negative answer: the lookup must refuse")
		}
		for _, want := range []string{"IPv6 (AAAA)", "delegation (NS)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
	})

	t.Run("an A delegation refuses even when AAAA answered", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", nil, []string{dnsNS("example.com")}), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", []string{dnsRecord(domain, "AAAA", "2001:db8::20")}, nil), 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("a failed A family must refuse even when AAAA answered")
		}
		for _, want := range []string{"IPv4 (A)", "delegation (NS)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
	})

	t.Run("an AAAA alias chain without a terminal answer refuses", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR",
				[]string{dnsRecord(domain, "CNAME", "target.example.net.")}, nil), 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("an alias chain without a terminal state must refuse")
		}
		for _, want := range []string{"IPv6 (AAAA)", "alias chain has no terminal answer"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), want)
			}
		}
	})

	t.Run("both families proven empty refuses with no address", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", nil, []string{dnsSOA(domain)}), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", nil, []string{dnsSOA(domain)}), 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil || !strings.Contains(err.Error(), "no address") {
			t.Fatalf("error = %v, want no address", err)
		}
	})

	t.Run("unrecognized output is an error and never an empty family", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			"something else entirely\n", 0)}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil || !strings.Contains(err.Error(), "could not be classified") {
			t.Fatalf("error = %v, want an unclassified-answer refusal", err)
		}
		if !strings.Contains(err.Error(), "IPv6 (AAAA)") {
			t.Fatalf("error = %q, want the unclassified family named", err.Error())
		}
	})

	t.Run("remote stderr is never carried into errors", func(t *testing.T) {
		replies := hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0, "", 1)
		aaaa := hostFamilyLookupCommand(hostResolverToolHost, domain, addressFamilyV6)
		reply := replies[aaaa]
		reply.errOut = "SYNTHETIC_REMOTE_MARKER_1043"
		replies[aaaa] = reply
		stub := &dnsCommandSSHStub{replies: replies}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil {
			t.Fatal("expected a refusal")
		}
		if strings.Contains(err.Error(), "SYNTHETIC_REMOTE_MARKER_1043") {
			t.Fatalf("error carried remote stderr: %q", err.Error())
		}
	})

	t.Run("a host without a status-capable DNS utility refuses", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: map[string]dnsCommandReply{
			hostResolverProbeCommand: {out: "none\n"},
		}}
		_, err := ResolveOnHost(stub)(context.Background(), domain)
		if err == nil || !strings.Contains(err.Error(), "no DNS utility that reports per-family status") {
			t.Fatalf("error = %v, want a per-family-status refusal", err)
		}
	})

	t.Run("dig fallback proves terminal answers with the authority section", func(t *testing.T) {
		dig := func(family addressFamily, status string, answers, authority []string) dnsCommandReply {
			return dnsCommandReply{
				out:  ";; Got answer:\n" + verboseReply(family, status, "qr rd ra", answers, authority),
				code: 0,
			}
		}
		replies := map[string]dnsCommandReply{
			hostResolverProbeCommand: {out: "/usr/bin/dig\n"},
			hostFamilyLookupCommand(hostResolverToolDig, domain, addressFamilyV4): dig(addressFamilyV4, "NOERROR",
				[]string{dnsRecord(domain, "A", "192.0.2.9")}, nil),
			hostFamilyLookupCommand(hostResolverToolDig, domain, addressFamilyV6): dig(addressFamilyV6, "NOERROR",
				nil, []string{dnsSOA(domain)}),
		}
		ips, err := ResolveOnHost(&dnsCommandSSHStub{replies: replies})(context.Background(), domain)
		if err != nil {
			t.Fatalf("ResolveOnHost (dig): %v", err)
		}
		if got := strings.Join(ipStrings(ips), ","); got != "192.0.2.9" {
			t.Fatalf("resolved = %q, want the A answer with a proven empty AAAA family", got)
		}
		if cmd := hostFamilyLookupCommand(hostResolverToolDig, domain, addressFamilyV6); !strings.Contains(cmd, "+authority") {
			t.Fatalf("dig lookup command %q must request the authority section", cmd)
		}
		replies[hostFamilyLookupCommand(hostResolverToolDig, domain, addressFamilyV6)] = dig(addressFamilyV6, "NOERROR",
			nil, []string{dnsNS(domain)})
		_, err = ResolveOnHost(&dnsCommandSSHStub{replies: replies})(context.Background(), domain)
		if err == nil || !strings.Contains(err.Error(), "delegation (NS)") {
			t.Fatalf("error = %v, want a delegation refusal from the dig path", err)
		}
		replies[hostFamilyLookupCommand(hostResolverToolDig, domain, addressFamilyV6)] = dig(addressFamilyV6, "SERVFAIL", nil, nil)
		_, err = ResolveOnHost(&dnsCommandSSHStub{replies: replies})(context.Background(), domain)
		if err == nil || !strings.Contains(err.Error(), "IPv6 (AAAA)") || !strings.Contains(err.Error(), "SERVFAIL") {
			t.Fatalf("error = %v, want the failed AAAA family with its DNS status", err)
		}
	})

	t.Run("nil client is refused", func(t *testing.T) {
		_, err := ResolveOnHost(nil)(context.Background(), "example.com")
		if err == nil || !strings.Contains(err.Error(), "no SSH client") {
			t.Fatalf("error = %v, want no SSH client", err)
		}
	})
}

// TestScanSNIWithHostResolverRequiresBothAddressFamilies drives the real scan
// path through scanner.ResolveOnHost over a command-boundary stub: an A answer
// with a failed or non-terminal AAAA reply is a dns_failed result with no dial,
// while a legitimate A-only host (direct or CNAME-backed) and a compatible
// dual-stack host still probe every resolved endpoint.
func TestScanSNIWithHostResolverRequiresBothAddressFamilies(t *testing.T) {
	const domain = "deployment-resolved.example.net"
	server, rootCAs := startScannerTLSServer(t, domain)
	geoDB := multiAddressGeoDB()
	routes := map[string]string{
		"192.0.2.9":    server.Listener.Addr().String(),
		"192.0.2.10":   server.Listener.Addr().String(),
		"2001:db8::20": server.Listener.Addr().String(),
	}
	scan := func(t *testing.T, stub *dnsCommandSSHStub) (ScanResult, *recordingDialer) {
		t.Helper()
		dialer := &recordingDialer{routes: routes}
		report, err := ScanSNI(context.Background(), "127.0.0.1", ScannerOptions{
			Concurrency:   1,
			Timeout:       2 * time.Second,
			Domains:       []string{domain},
			GeoDB:         geoDB,
			RootCAs:       rootCAs,
			ResolveDomain: ResolveOnHost(stub),
			DialContext:   dialer.dial,
		})
		if err != nil {
			t.Fatalf("ScanSNI: %v", err)
		}
		if len(report.Results) != 1 {
			t.Fatalf("results = %+v, want one result", report.Results)
		}
		return report.Results[0], dialer
	}

	t.Run("A answer with failed AAAA lookup is dns_failed with no dial", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			"Host "+domain+" not found: 2(SERVFAIL)\n", 1)}
		result, dialer := scan(t, stub)
		if result.Status != "dns_failed" {
			t.Fatalf("status = %q (%s), want dns_failed when the AAAA lookup failed", result.Status, result.Reason)
		}
		if !strings.Contains(result.Reason, "IPv6 (AAAA)") {
			t.Fatalf("reason = %q, want the failed family named", result.Reason)
		}
		if len(result.ResolvedIPs) != 0 {
			t.Fatalf("ResolvedIPs = %v, want no address set from an incomplete observation", result.ResolvedIPs)
		}
		if len(dialer.snapshot()) != 0 {
			t.Fatalf("dialed %v, want no probe of an incompletely observed host", dialer.snapshot())
		}
	})

	t.Run("AAAA delegation is dns_failed with no dial", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", nil, []string{dnsNS("example.net")}), 0)}
		result, dialer := scan(t, stub)
		if result.Status != "dns_failed" {
			t.Fatalf("status = %q (%s), want dns_failed for a delegation", result.Status, result.Reason)
		}
		for _, want := range []string{"IPv6 (AAAA)", "delegation (NS)"} {
			if !strings.Contains(result.Reason, want) {
				t.Fatalf("reason = %q, want it to name %q", result.Reason, want)
			}
		}
		if len(result.ResolvedIPs) != 0 {
			t.Fatalf("ResolvedIPs = %v, want no address set from a referral", result.ResolvedIPs)
		}
		if len(dialer.snapshot()) != 0 {
			t.Fatalf("dialed %v, want no probe of an incompletely observed host", dialer.snapshot())
		}
	})

	t.Run("legitimate A-only host passes and probes its A endpoint", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{dnsRecord(domain, "A", "192.0.2.9")}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR", nil, []string{dnsSOA(domain)}), 0)}
		result, dialer := scan(t, stub)
		if result.Status != "ok" {
			t.Fatalf("status = %q (%s), want ok for an authoritative A-only host", result.Status, result.Reason)
		}
		if got := strings.Join(dialer.snapshot(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the A endpoint", got)
		}
		if got := strings.Join(result.ResolvedIPs, ","); got != "192.0.2.9" {
			t.Fatalf("ResolvedIPs = %q, want the A answer", got)
		}
	})

	t.Run("CNAME-backed A-only host passes and probes its A endpoint", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{
				dnsRecord(domain, "CNAME", "origin.example.net."),
				dnsRecord("origin.example.net", "A", "192.0.2.9"),
			}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR",
				[]string{dnsRecord(domain, "CNAME", "origin.example.net.")}, []string{dnsSOA("example.net")}), 0)}
		result, dialer := scan(t, stub)
		if result.Status != "ok" {
			t.Fatalf("status = %q (%s), want ok for a CNAME-backed A-only host", result.Status, result.Reason)
		}
		if got := strings.Join(dialer.snapshot(), ","); got != "192.0.2.9:443" {
			t.Fatalf("dialed = %q, want the A endpoint", got)
		}
	})

	t.Run("compatible dual-stack host probes both endpoints", func(t *testing.T) {
		stub := &dnsCommandSSHStub{replies: hostLookupReplies(domain,
			hostVerboseReply(domain, addressFamilyV4, "NOERROR", []string{
				dnsRecord(domain, "A", "192.0.2.9"),
				dnsRecord(domain, "A", "192.0.2.10"),
			}, nil), 0,
			hostVerboseReply(domain, addressFamilyV6, "NOERROR",
				[]string{dnsRecord(domain, "AAAA", "2001:db8::20")}, nil), 0)}
		result, dialer := scan(t, stub)
		if result.Status != "ok" {
			t.Fatalf("status = %q (%s), want ok", result.Status, result.Reason)
		}
		if got := strings.Join(dialer.snapshot(), ","); got != "192.0.2.9:443,192.0.2.10:443,[2001:db8::20]:443" {
			t.Fatalf("dialed = %q, want every resolved endpoint", got)
		}
	})
}
