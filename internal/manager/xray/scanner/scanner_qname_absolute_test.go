package scanner

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// searchSuffixDNSStub models the deployment-host resolver when the host has a
// DNS search suffix and a higher ndots setting: a relative lookup is answered
// for the suffix-expanded name, while an absolute (root-dot) lookup is answered
// for the authorized name. It records every lookup query it received so a test
// can assert which QNAME actually reached the deployment resolver.
type searchSuffixDNSStub struct {
	ssh.SSHClient
	mu             sync.Mutex
	toolPath       string
	authorized     string
	authorizedZone string
	suffixZone     string
	answerIP       string
	decoyIP        string
	forceSuffix    bool
	dropQuestion   bool
	commands       []string
	queries        []string
}

func (s *searchSuffixDNSStub) RunCommand(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, cmd)
	if cmd == hostResolverProbeCommand {
		return s.toolPath + "\n", "", 0, nil
	}
	name, family, ok := searchSuffixLookupTarget(cmd)
	if !ok {
		return "", "", 127, nil
	}
	s.queries = append(s.queries, name)
	absoluteAuthorized := s.authorized + "."
	suffixExpanded := absoluteAuthorized + s.suffixZone + "."
	replyName := absoluteAuthorized
	if s.forceSuffix || !strings.HasSuffix(name, ".") {
		replyName = suffixExpanded
	}
	var answers, authority []string
	switch {
	case replyName == absoluteAuthorized && family == addressFamilyV4:
		answers = []string{dnsRecord(s.authorized, "A", s.answerIP)}
	case replyName == absoluteAuthorized:
		authority = []string{dnsSOA(s.authorizedZone)}
	case family == addressFamilyV4:
		answers = []string{dnsRecord(strings.TrimSuffix(replyName, "."), "A", s.decoyIP)}
	default:
		authority = []string{dnsSOA(s.suffixZone)}
	}
	reply := verboseReply(strings.TrimSuffix(replyName, "."), family, "NOERROR", "qr rd ra", answers, authority)
	if s.dropQuestion {
		reply = stripDNSQuestionSection(reply)
	}
	return reply, "", 0, nil
}

func (s *searchSuffixDNSStub) issued() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func (s *searchSuffixDNSStub) queriedNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

// searchSuffixLookupTarget extracts the queried name and family from a
// deployment-host lookup command. It is deliberately tolerant of the utility
// so the stub sees the real QNAME the production command asks for.
func searchSuffixLookupTarget(cmd string) (string, addressFamily, bool) {
	var family addressFamily
	switch {
	case strings.Contains(cmd, "-t AAAA "):
		family = addressFamilyV6
	case strings.Contains(cmd, "-t A "):
		family = addressFamilyV4
	default:
		return "", "", false
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "", "", false
	}
	name := strings.Trim(fields[len(fields)-1], "'\"")
	if name == "" {
		return "", "", false
	}
	return name, family, true
}

// stripDNSQuestionSection removes the question section from a verbose reply so
// this fixture can exercise answer-owner attribution without a printed
// question.
func stripDNSQuestionSection(reply string) string {
	const marker = ";; QUESTION SECTION:\n"
	start := strings.Index(reply, marker)
	if start < 0 {
		return reply
	}
	rest := reply[start+len(marker):]
	end := strings.Index(rest, "\n\n")
	if end < 0 {
		return reply
	}
	return reply[:start] + rest[end+2:]
}

// TestScanSNIDeploymentResolverPreservesAbsoluteAuthorizedQNAME drives the
// production-default deployment resolver seam (ResolveOnHost over the SSH
// command boundary) with a search-suffix resolver configuration. An absolute
// authorized QNAME must be sent for each address family and every resolver
// tool: the suffix-expanded name that would answer a relative query must be
// neither queried nor treated as evidence, while the authorized absolute name
// reaches the exact-IP:443 TLS dial with the original SNI. A suffix-expanded
// answer is refused fail-closed even when it arrives for the absolute query.
func TestScanSNIDeploymentResolverPreservesAbsoluteAuthorizedQNAME(t *testing.T) {
	const (
		domain         = "authorized-qname.example.net"
		authorizedZone = "example.net"
		suffixZone     = "corp.example.net"
		suffixName     = domain + "." + suffixZone + "."
		answerIP       = "11.0.0.9"
		decoyIP        = "11.0.0.10"
	)
	tools := []struct {
		name     string
		toolPath string
	}{
		{name: "host", toolPath: "/usr/bin/host"},
		{name: "dig", toolPath: "/usr/bin/dig"},
	}
	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			stubBase := func() *searchSuffixDNSStub {
				return &searchSuffixDNSStub{
					toolPath:       tool.toolPath,
					authorized:     domain,
					authorizedZone: authorizedZone,
					suffixZone:     suffixZone,
					answerIP:       answerIP,
					decoyIP:        decoyIP,
				}
			}

			t.Run("authorized absolute name answers and reaches the exact-IP TLS dial", func(t *testing.T) {
				stub := stubBase()
				server, rootCAs := startScannerTLSServer(t, domain)
				dialer := &recordingDialer{routes: map[string]string{answerIP: server.Listener.Addr().String()}}
				report, err := ScanSNI(context.Background(), netip.MustParseAddr("11.0.0.1"), ScannerOptions{
					Concurrency:   1,
					Timeout:       2 * time.Second,
					Inventory:     testInventory(t, domain),
					GeoDB:         multiAddressGeoDB(),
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
				result := report.Results[0]
				if result.Status != "ok" {
					t.Fatalf("status = %q (%s), want ok from the absolute authorized answer", result.Status, result.Reason)
				}
				if !result.NegotiationMeasured || !result.TLS13 || !result.X25519 || !result.ALPNH2 || result.ALPN != "h2" {
					t.Fatalf("result = %+v, want a measured compatible TLS 1.3 X25519 h2 target", result)
				}
				if got := strings.Join(result.ResolvedIPs, ","); got != answerIP {
					t.Fatalf("ResolvedIPs = %q, want the authorized answer %q", got, answerIP)
				}
				if got := strings.Join(dialer.snapshot(), ","); got != answerIP+":443" {
					t.Fatalf("dialed = %q, want the exact resolved IP:443 endpoint", got)
				}
				if strings.Contains(strings.Join(dialer.snapshot(), ","), decoyIP) {
					t.Fatalf("dialed %v, want never the suffix-expanded decoy address", dialer.snapshot())
				}

				queries := stub.queriedNames()
				if len(queries) != 2 {
					t.Fatalf("queried names = %v, want one A and one AAAA lookup", queries)
				}
				for _, name := range queries {
					if name != domain+"." {
						t.Fatalf("deployment lookup asked for %q, want the absolute authorized name %q", name, domain+".")
					}
					if strings.Contains(name, suffixZone) || name == domain {
						t.Fatalf("deployment lookup asked for %q, which is a relative or suffix-expanded name", name)
					}
				}
				for _, cmd := range stub.issued() {
					if strings.Contains(cmd, suffixZone) {
						t.Fatalf("deployment DNS command %q references the search suffix", cmd)
					}
				}
			})

			t.Run("suffix-expanded reply question is refused as evidence", func(t *testing.T) {
				stub := stubBase()
				stub.forceSuffix = true
				dialer := &recordingDialer{routes: map[string]string{answerIP: "127.0.0.1:1", decoyIP: "127.0.0.1:1"}}
				report, err := ScanSNI(context.Background(), netip.MustParseAddr("11.0.0.1"), ScannerOptions{
					Concurrency:   1,
					Timeout:       time.Second,
					Inventory:     testInventory(t, domain),
					GeoDB:         multiAddressGeoDB(),
					ResolveDomain: ResolveOnHost(stub),
					DialContext:   dialer.dial,
				})
				if err != nil {
					t.Fatalf("ScanSNI: %v", err)
				}
				result := report.Results[0]
				if result.Status != "dns_failed" {
					t.Fatalf("status = %q (%s), want dns_failed for a suffix-expanded answer", result.Status, result.Reason)
				}
				if !strings.Contains(result.Reason, "not the queried name") {
					t.Fatalf("reason = %q, want question attribution to refuse the suffix-expanded name", result.Reason)
				}
				if len(result.ResolvedIPs) != 0 {
					t.Fatalf("ResolvedIPs = %v, want no evidence from a suffix-expanded answer", result.ResolvedIPs)
				}
				if len(dialer.snapshot()) != 0 {
					t.Fatalf("dialed %v, want no dial for a suffix-expanded answer", dialer.snapshot())
				}
				for _, name := range stub.queriedNames() {
					if name != domain+"." {
						t.Fatalf("deployment lookup asked for %q, want the absolute authorized name %q", name, domain+".")
					}
				}
			})

			t.Run("suffix-expanded answer owner without a question is refused", func(t *testing.T) {
				stub := stubBase()
				stub.forceSuffix = true
				stub.dropQuestion = true
				dialer := &recordingDialer{routes: map[string]string{answerIP: "127.0.0.1:1", decoyIP: "127.0.0.1:1"}}
				report, err := ScanSNI(context.Background(), netip.MustParseAddr("11.0.0.1"), ScannerOptions{
					Concurrency:   1,
					Timeout:       time.Second,
					Inventory:     testInventory(t, domain),
					GeoDB:         multiAddressGeoDB(),
					ResolveDomain: ResolveOnHost(stub),
					DialContext:   dialer.dial,
				})
				if err != nil {
					t.Fatalf("ScanSNI: %v", err)
				}
				result := report.Results[0]
				if result.Status != "dns_failed" {
					t.Fatalf("status = %q (%s), want dns_failed for a suffix-expanded answer owner", result.Status, result.Reason)
				}
				if !strings.Contains(result.Reason, "not the terminal owner") {
					t.Fatalf("reason = %q, want answer-owner attribution to refuse the suffix-expanded owner", result.Reason)
				}
				if len(result.ResolvedIPs) != 0 {
					t.Fatalf("ResolvedIPs = %v, want no evidence from a suffix-expanded answer owner", result.ResolvedIPs)
				}
				if len(dialer.snapshot()) != 0 {
					t.Fatalf("dialed %v, want no dial for a suffix-expanded answer owner", dialer.snapshot())
				}
				if strings.Contains(strings.Join(stub.queriedNames(), ","), suffixName) {
					t.Fatalf("queried names = %v, want never the suffix-expanded name", stub.queriedNames())
				}
			})
		})
	}
}

// TestResolveOnHostSearchSuffixFixtureWouldAnswerRelativeQueries proves the
// search-suffix fixture used by the production-seam regression is live: a
// relative query is answered by the suffix-expanded name it models.
func TestResolveOnHostSearchSuffixFixtureWouldAnswerRelativeQueries(t *testing.T) {
	const (
		domain     = "authorized-qname.example.net"
		suffixZone = "corp.example.net"
		decoyIP    = "11.0.0.10"
	)
	stub := &searchSuffixDNSStub{
		toolPath:       "/usr/bin/host",
		authorized:     domain,
		authorizedZone: "example.net",
		suffixZone:     suffixZone,
		answerIP:       "11.0.0.9",
		decoyIP:        decoyIP,
	}
	out, _, code, err := stub.RunCommand(context.Background(), "LC_ALL=C host -v -t A '"+domain+"'")
	if err != nil || code != 0 {
		t.Fatalf("relative lookup reply: code=%d err=%v", code, err)
	}
	if !strings.Contains(out, domain+"."+suffixZone+".") {
		t.Fatalf("relative query reply does not name the suffix-expanded name %q: %s", domain+"."+suffixZone+".", out)
	}
	if !strings.Contains(out, decoyIP) {
		t.Fatalf("relative query reply does not carry the suffix-expanded decoy address %q: %s", decoyIP, out)
	}
}
