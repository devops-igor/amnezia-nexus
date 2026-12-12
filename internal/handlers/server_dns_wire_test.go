package handlers

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

func dnsTestRequest(kind string) dnsRequest {
	return dnsRequest{
		Version: 1, Kind: kind, RequestID: strings.Repeat("1", 32), Incarnation: strings.Repeat("2", 32),
		OperationID: strings.Repeat("3", 32), BaseToken: strings.Repeat("4", 32), ExpectedIPv4: "192.0.2.6",
	}
}

func dnsWireBody(t *testing.T, kind, ipv4 string, extra map[string]any) map[string]json.RawMessage {
	t.Helper()
	fields := map[string]any{
		"version": 1, "kind": kind, "request_id": strings.Repeat("1", 32), "incarnation": strings.Repeat("2", 32),
		"operation_id": strings.Repeat("3", 32), "base_token": strings.Repeat("4", 32), "expected_ipv4": ipv4,
	}
	for key, value := range extra {
		fields[key] = value
	}
	body, err := json.Marshal(map[string]any{"protocol": "dns", "dns": fields})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dnsObject(body)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestDNSRequestDecode(t *testing.T) {
	for _, kind := range []string{"submit", "receipt"} {
		request, err := decodeDNSRequest(dnsWireBody(t, kind, "192.0.2.6", nil), kind)
		if err != nil || request != dnsTestRequest(kind) {
			t.Fatalf("%s decode = %+v, %v", kind, request, err)
		}
	}
	for _, tc := range []struct {
		name string
		kind string
		body map[string]json.RawMessage
	}{
		{"wrong route kind", "submit", dnsWireBody(t, "receipt", "192.0.2.6", nil)},
		{"non-canonical address", "submit", dnsWireBody(t, "submit", "192.0.002.6", nil)},
		{"ipv6 address", "submit", dnsWireBody(t, "submit", "2001:db8::1", nil)},
		{"client bytes", "submit", dnsWireBody(t, "submit", "192.0.2.6", map[string]any{"candidate": "zone"})},
		{"client digest", "submit", dnsWireBody(t, "submit", "192.0.2.6", map[string]any{"candidate_sha256": strings.Repeat("a", 64)})},
		{"request id reused as operation", "submit", dnsWireBody(t, "submit", "192.0.2.6", map[string]any{"request_id": strings.Repeat("3", 32)})},
		{"short operation id", "submit", dnsWireBody(t, "submit", "192.0.2.6", map[string]any{"operation_id": "abc"})},
		{"fraction version", "submit", dnsWireBody(t, "submit", "192.0.2.6", map[string]any{"version": 1.5})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeDNSRequest(tc.body, tc.kind); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
}

func TestDNSParsersReadRecordedShapes(t *testing.T) {
	digHeader := ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n;; flags: qr aa ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n"
	answer := func(kind, rdata string) string {
		return digHeader + ";; ANSWER SECTION:\npoc.nexus.test.\t\t30\tIN\t" + kind + "\t" + rdata + "\n\n;; Query time: 0 msec\n"
	}
	for _, tc := range []struct {
		name string
		out  string
		ok   bool
	}{
		{"apex A", answer("A", "203.0.113.30"), true},
		{"two answers", digHeader + ";; ANSWER SECTION:\npoc.nexus.test.		30	IN	A	203.0.113.30\npoc.nexus.test.		30	IN	A	203.0.113.31\n\n", false},
		{"non-authoritative", strings.Replace(answer("A", "203.0.113.30"), "qr aa ra", "qr ra", 1), false},
		{"nxdomain", strings.Replace(answer("A", "203.0.113.30"), "status: NOERROR", "status: NXDOMAIN", 1), false},
		{"other name", strings.Replace(answer("A", "203.0.113.30"), "poc.nexus.test.		30", "other.test.		30", 1), false},
		{"ipv6 rdata", answer("A", "2001:db8::1"), false},
		{"no answer section", digHeader, false},
		{"service failure", ";; communications error to 127.0.0.1#53: timed out\n", false},
	} {
		t.Run("A/"+tc.name, func(t *testing.T) {
			got, ok := parseDNSApexA(tc.out)
			if ok != tc.ok || (ok && got != "203.0.113.30") {
				t.Fatalf("parseDNSApexA = %q, %v", got, ok)
			}
		})
	}
	for _, tc := range []struct {
		name string
		out  string
		want int64
		ok   bool
	}{
		{"serial", answer("SOA", "ns.poc.nexus.test. hostmaster.poc.nexus.test. 7 60 60 3600 30"), 7, true},
		{"no serial", answer("SOA", "ns.poc.nexus.test. hostmaster.poc.nexus.test."), 0, false},
		{"wrong type", answer("A", "203.0.113.30"), 0, false},
	} {
		t.Run("SOA/"+tc.name, func(t *testing.T) {
			got, ok := parseDNSApexSOA(tc.out)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("parseDNSApexSOA = %d, %v", got, ok)
			}
		})
	}
	t.Run("digest", func(t *testing.T) {
		digest := strings.Repeat("a", 64)
		if got, ok := parseDNSDigest(digest + "  " + dnsZonePath + "\n"); !ok || got != digest {
			t.Fatalf("digest = %q, %v", got, ok)
		}
		for _, bad := range []string{digest + "  /other/zone\n", strings.Repeat("g", 64) + "  " + dnsZonePath + "\n", ""} {
			if _, ok := parseDNSDigest(bad); ok {
				t.Fatalf("accepted digest output %q", bad)
			}
		}
	})
	t.Run("container", func(t *testing.T) {
		if healthy, ok := parseDNSContainer(`{"Service":"dns","State":"running","Health":"healthy"}`); !ok || !healthy {
			t.Fatal("healthy container not parsed")
		}
		if healthy, ok := parseDNSContainer(`[{"Service":"dns","State":"running","Health":"healthy"}]`); !ok || !healthy {
			t.Fatal("array shape not parsed")
		}
		if healthy, ok := parseDNSContainer(`{"Service":"dns","State":"running","Health":"starting"}`); !ok || healthy {
			t.Fatal("an unhealthy container must parse but not be healthy")
		}
		for _, bad := range []string{
			`{"Service":"other","State":"running","Health":"healthy"}`,
			`[{"Service":"dns","State":"running","Health":"healthy"},{"Service":"dns","State":"running","Health":"healthy"}]`,
			`{"Service":`,
			`[{"Service":`,
			"",
		} {
			if _, ok := parseDNSContainer(bad); ok {
				t.Fatalf("accepted container state %q", bad)
			}
		}
	})
}

func TestDNSEvidenceNeedsEveryObservation(t *testing.T) {
	zone := dnsZoneBytes(4, "203.0.113.30")
	op := &database.DNSOperation{Serial: 4, ExpectedIPv4: "203.0.113.30", CandidateSHA256: dnsZoneDigest(zone)}
	digest := dnsZoneDigest(zone)
	outputs := []string{
		digest + "  " + dnsZonePath + "\n",
		`{"Service":"dns","State":"running","Health":"healthy"}`,
		";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n;; ANSWER SECTION:\npoc.nexus.test.\t30\tIN\tA\t203.0.113.30\n",
		";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n;; ANSWER SECTION:\npoc.nexus.test.\t30\tIN\tSOA\tns.poc.nexus.test. hostmaster.poc.nexus.test. 4 60 60 3600 30\n",
	}
	evidence := parseDNSEvidence(outputs)
	apex, apexOK := parseDNSApexA(outputs[2])
	evidence.apexOK = apexOK && apex == op.ExpectedIPv4
	if !evidence.readable() || !dnsEvidenceMatches(op, evidence) {
		t.Fatalf("complete evidence did not match: %+v", evidence)
	}
	for name, mutate := range map[string]func([]string){
		"digest": func(out []string) { out[0] = strings.Repeat("0", 64) + "  " + dnsZonePath + "\n" },
		"health": func(out []string) { out[1] = `{"Service":"dns","State":"running","Health":"starting"}` },
		"apex":   func(out []string) { out[2] = strings.Replace(out[2], "203.0.113.30", "203.0.113.31", 1) },
		"serial": func(out []string) { out[3] = strings.Replace(out[3], " 4 60", " 5 60", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := append([]string(nil), outputs...)
			mutate(mutated)
			observed := parseDNSEvidence(mutated)
			if apex, ok := parseDNSApexA(mutated[2]); ok {
				observed.apexOK = apex == op.ExpectedIPv4
			}
			if dnsEvidenceMatches(op, observed) {
				t.Fatal("mismatched evidence matched")
			}
		})
	}
}

func TestDNSReceiptProjectsTheRecord(t *testing.T) {
	request := dnsTestRequest("receipt")
	observed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	op := &database.DNSOperation{State: database.DNSStateVerified, Serial: 2, CandidateSHA256: strings.Repeat("a", 64), ObservedAt: observed}
	receipt := dnsReceiptFrom(request, op)
	if receipt.Result != "operation" || receipt.State != database.DNSStateVerified || receipt.Serial != 2 ||
		receipt.CandidateSHA256 != op.CandidateSHA256 || receipt.ObservedAt == nil || *receipt.ObservedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("receipt = %+v", receipt)
	}
	if receipt.Reason != nil {
		t.Fatal("a verified receipt carried a reason")
	}
	op.State, op.Reason, op.ObservedAt = database.DNSStateUnresolved, dnsReasonPublication, time.Time{}
	receipt = dnsReceiptFrom(request, op)
	if receipt.Reason == nil || *receipt.Reason != dnsReasonPublication || receipt.ObservedAt != nil {
		t.Fatalf("unresolved receipt = %+v", receipt)
	}
}
