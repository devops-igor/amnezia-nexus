package scanner

import (
	"fmt"
	"strings"
	"testing"
)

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
		query   string
		wantIPs string
		wantErr string
	}{
		{
			name:    "terminal A answer",
			family:  addressFamilyV4,
			stdout:  verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra", []string{dnsRecord(zone, "A", "192.0.2.9")}, nil),
			wantIPs: "192.0.2.9",
		},
		{
			name:   "terminal negative answer with SOA",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
		},
		{
			name:   "terminal negative answer at the end of an alias chain",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net.")}, []string{dnsSOA("example.net")}),
		},
		{
			name:   "alias chain to a terminal positive answer",
			family: addressFamilyV4,
			stdout: verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net."), dnsRecord("target.example.net", "A", "192.0.2.9")}, nil),
			wantIPs: "192.0.2.9",
		},
		{
			name:    "delegation with NS authority is not a negative answer",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{dnsNS(zone)}),
			wantErr: "delegation (NS)",
		},
		{
			name:   "covering SOA with same-zone NS is valid Type 1 NODATA",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{dnsSOA(zone), dnsNS(zone)}),
		},
		{
			name:    "referral NS for a child zone beside the covering SOA refuses",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{dnsSOA(zone), dnsNS("sub.example.com")}),
			wantErr: "delegation (NS)",
		},
		{
			name:   "SOA for a zone that does not cover the alias destination refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net.")}, []string{dnsSOA(zone)}),
			wantErr: "does not cover the destination",
		},
		{
			name:    "ambiguous authority with two SOA records refuses",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{dnsSOA(zone), dnsSOA("other.example.com")}),
			wantErr: "ambiguous",
		},
		{
			name:    "incomplete SOA rdata refuses as unparseable proof",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{"example.com. 60 IN SOA ns.example.com."}),
			wantErr: "incomplete SOA record",
		},
		{
			name:    "question naming a different host refuses",
			family:  aaaa,
			query:   "other.example.com",
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
			wantErr: "not the queried name",
		},
		{
			name:   "answer record for an unrelated owner refuses",
			family: addressFamilyV4,
			stdout: verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{dnsRecord("other.example.com", "A", "192.0.2.9")}, nil),
			wantErr: "terminal owner",
		},
		{
			name:   "alias chain with an address for a non-terminal owner refuses",
			family: addressFamilyV4,
			stdout: verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{
					dnsRecord(zone, "CNAME", "target.example.net."),
					dnsRecord("other.example.com", "A", "192.0.2.9"),
				}, nil),
			wantErr: "terminal owner",
		},
		{
			name:   "alias chain with an unrelated alias record refuses",
			family: addressFamilyV4,
			stdout: verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{
					dnsRecord(zone, "CNAME", "target.example.net."),
					dnsRecord("target.example.net", "A", "192.0.2.9"),
					dnsRecord("stranger.example.com", "CNAME", "elsewhere.example.com."),
				}, nil),
			wantErr: "unrelated alias",
		},
		{
			name:   "alias chain loop refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{
					dnsRecord(zone, "CNAME", "a.example.net."),
					dnsRecord("a.example.net", "CNAME", zone+"."),
				}, nil),
			wantErr: "loops at",
		},
		{
			name:   "two-hop alias chain to a terminal address is accepted",
			family: addressFamilyV4,
			stdout: verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra",
				[]string{
					dnsRecord(zone, "CNAME", "a.example.net."),
					dnsRecord("a.example.net", "CNAME", "target.example.net."),
					dnsRecord("target.example.net", "A", "192.0.2.9"),
				}, nil),
			wantIPs: "192.0.2.9",
		},
		{
			name:   "alias chain without a terminal answer refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "CNAME", "target.example.net.")}, nil),
			wantErr: "alias chain has no terminal answer",
		},
		{
			name:    "empty answer without SOA proof refuses",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, nil),
			wantErr: "no terminal negative answer",
		},
		{
			name:    "truncated reply refuses even with an answer",
			family:  addressFamilyV4,
			stdout:  verboseReply(zone, addressFamilyV4, "NOERROR", "qr rd ra tc", []string{dnsRecord(zone, "A", "192.0.2.9")}, nil),
			wantErr: "truncated",
		},
		{
			name:    "non-NOERROR status refuses",
			family:  aaaa,
			stdout:  verboseReply(zone, aaaa, "SERVFAIL", "qr rd ra", nil, []string{dnsSOA(zone)}),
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
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "TXT", `"text"`)}, []string{dnsSOA(zone)}),
			wantErr: "unexpected TXT record",
		},
		{
			name:   "answer record of the other family refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{dnsRecord(zone, "AAAA", "192.0.2.9")}, nil),
			wantErr: "unrecognized AAAA answer",
		},
		{
			name:   "malformed answer record refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				[]string{"truncated-record"}, []string{dnsSOA(zone)}),
			wantErr: "unrecognized answer record",
		},
		{
			name:   "malformed authority record refuses",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra",
				nil, []string{"not-a-record"}),
			wantErr: "unrecognized authority record",
		},
		{
			name:   "the final reply block is the one classified",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "SERVFAIL", "qr rd ra", nil, nil) +
				verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
		},
		{
			name:   "an earlier terminal block does not hide the final referral",
			family: aaaa,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}) +
				verboseReply(zone, aaaa, "NOERROR", "qr rd", nil, []string{dnsNS(zone)}),
			wantErr: "delegation (NS)",
		},
		{
			name:   "OPT pseudosection and comments are ignored",
			family: aaaa,
			stdout: ";; Got answer:\n" + verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}) +
				";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := tt.query
			if query == "" {
				query = zone
			}
			ips, err := parseFamilyObservation(query, tt.family, tt.stdout, tt.code)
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

// replyWithQuestionLines renders a NOERROR reply carrying the given raw
// question record lines, so question-shape refusals can be exercised directly.
func replyWithQuestionLines(questions, authority []string) string {
	var b strings.Builder
	b.WriteString(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7\n")
	b.WriteString(";; flags: qr rd ra; QUERY: 1\n\n")
	b.WriteString(";; QUESTION SECTION:\n" + strings.Join(questions, "\n") + "\n\n")
	if len(authority) > 0 {
		b.WriteString(";; AUTHORITY SECTION:\n" + strings.Join(authority, "\n") + "\n\n")
	}
	return b.String()
}

// TestParseFamilyObservationRefusesMalformedQuestionAndAuthorityShapes pins
// the remaining attribution refusals: question shape, alias record shape and
// the parseability of the negative proof.
func TestParseFamilyObservationRefusesMalformedQuestionAndAuthorityShapes(t *testing.T) {
	const zone = "example.com"
	const aaaa = addressFamilyV6
	tests := []struct {
		name    string
		query   string
		stdout  string
		wantErr string
	}{
		{
			name:    "two question records refuse as ambiguous",
			query:   zone,
			stdout:  replyWithQuestionLines([]string{";example.com.	IN	AAAA", ";other.example.com.	IN	AAAA"}, []string{dnsSOA(zone)}),
			wantErr: "ambiguous",
		},
		{
			name:    "malformed question record refuses",
			query:   zone,
			stdout:  replyWithQuestionLines([]string{";broken"}, []string{dnsSOA(zone)}),
			wantErr: "unrecognized question record",
		},
		{
			name:    "relative question name refuses",
			query:   zone,
			stdout:  replyWithQuestionLines([]string{";example.com	IN	AAAA"}, []string{dnsSOA(zone)}),
			wantErr: "not an absolute name",
		},
		{
			name:    "question type mismatch refuses",
			query:   zone,
			stdout:  replyWithQuestionLines([]string{";example.com.	IN	A"}, []string{dnsSOA(zone)}),
			wantErr: "not the queried type",
		},
		{
			name:    "empty query name refuses against the question",
			query:   " ",
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
			wantErr: "not the queried name",
		},
		{
			name:   "query name with trailing dot and case is normalized",
			query:  "Example.COM.",
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)}),
		},
		{
			name:    "relative alias target refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", []string{dnsRecord(zone, "CNAME", "origin.example.net")}, nil),
			wantErr: "alias target",
		},
		{
			name:    "relative answer owner refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", []string{"example.com 60 IN AAAA 2001:db8::20"}, nil),
			wantErr: "answer owner",
		},
		{
			name:  "conflicting aliases for one owner refuse",
			query: zone,
			stdout: verboseReply(zone, aaaa, "NOERROR", "qr rd ra", []string{
				dnsRecord(zone, "CNAME", "a.example.net."),
				dnsRecord(zone, "CNAME", "b.example.net."),
			}, nil),
			wantErr: "conflicting aliases",
		},
		{
			name:    "relative authority owner refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com 60 IN SOA ns.example.com. hostmaster.example.com. 1 7200 900 1209600 86400"}),
			wantErr: "authority owner",
		},
		{
			name:    "SOA without an absolute primary nameserver refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com. 60 IN SOA ns hostmaster.example.com. 1 7200 900 1209600 86400"}),
			wantErr: "no absolute primary nameserver",
		},
		{
			name:    "SOA without an absolute hostmaster refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com. 60 IN SOA ns.example.com. hostmaster 1 7200 900 1209600 86400"}),
			wantErr: "no absolute hostmaster name",
		},
		{
			name:    "NS record with no nameserver refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com. 60 IN NS"}),
			wantErr: "has no nameserver",
		},
		{
			name:    "NS record with a relative nameserver refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com. 60 IN NS ns1"}),
			wantErr: "no absolute nameserver",
		},
		{
			name:    "unknown authority record type refuses",
			query:   zone,
			stdout:  verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{"example.com. 60 IN A 192.0.2.9"}),
			wantErr: "unrecognized authority record",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := parseFamilyObservation(tt.query, aaaa, tt.stdout, 0)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("parseFamilyObservation: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to name %q", err, tt.wantErr)
			}
			if len(ips) != 0 {
				t.Fatalf("ips = %v, want none on a refusal", ipStrings(ips))
			}
		})
	}

	t.Run("a reply without a question section is attributed through its answer chain", func(t *testing.T) {
		stdout := verboseReply(zone, aaaa, "NOERROR", "qr rd ra", nil, []string{dnsSOA(zone)})
		stdout = strings.Replace(stdout, ";; QUESTION SECTION:\n;"+zone+".			IN	AAAA\n\n", "", 1)
		if strings.Contains(stdout, "QUESTION SECTION") {
			t.Fatal("fixture still carries a question section")
		}
		if _, err := parseFamilyObservation(zone, aaaa, stdout, 0); err != nil {
			t.Fatalf("parseFamilyObservation (no question section): %v", err)
		}
	})

	t.Run("alias chain longer than the link limit refuses", func(t *testing.T) {
		answers := make([]string, 0, maxAliasChain+1)
		answers = append(answers, dnsRecord(zone, "CNAME", "hop1.example.com."))
		for i := 1; i <= maxAliasChain; i++ {
			answers = append(answers, dnsRecord(fmt.Sprintf("hop%d.example.com", i), "CNAME", fmt.Sprintf("hop%d.example.com.", i+1)))
		}
		stdout := verboseReply(zone, aaaa, "NOERROR", "qr rd ra", answers, []string{dnsSOA(zone)})
		_, err := parseFamilyObservation(zone, aaaa, stdout, 0)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v, want a chain-length refusal", err)
		}
	})
}
