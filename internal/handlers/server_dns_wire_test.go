package handlers

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

func dnsTestIdentity(kind string) dnsExchangeID {
	return dnsExchangeID{
		Version: 1, Kind: kind, RequestID: strings.Repeat("1", 32), Incarnation: strings.Repeat("2", 32),
		dnsOperationID: dnsOperationID{OperationID: strings.Repeat("3", 32), BaseToken: strings.Repeat("4", 32),
			CandidateSHA256: strings.Repeat("a", 64), ExpectedIPv4: "192.0.2.6"},
	}
}

func dnsTestJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestDNSWireReceiptDispositions(t *testing.T) {
	id := dnsTestIdentity("receipt")
	candidate, predecessor := "candidate", "predecessor"
	validation, failed, unresolved := "validation", "verification_failed", "recovery_unproven"
	for _, tc := range []struct {
		state                       string
		candidate, verified, reason *string
		valid                       bool
	}{
		{"pending", nil, nil, nil, true},
		{"pending", &candidate, &predecessor, nil, false},
		{"verified", &candidate, &candidate, nil, true},
		{"verified", &candidate, &predecessor, nil, false},
		{"refused_validation", nil, nil, &validation, true},
		{"refused_validation", nil, &predecessor, &validation, false},
		{"restored", &candidate, &predecessor, &failed, true},
		{"restored", &candidate, nil, &failed, true},
		{"restored", &candidate, nil, &validation, false},
		{"unresolved", &candidate, nil, &unresolved, true},
		{"unresolved", &candidate, &predecessor, &unresolved, false},
		{"other", nil, nil, nil, false},
	} {
		t.Run(tc.state+"/"+map[bool]string{true: "valid", false: "invalid"}[tc.valid], func(t *testing.T) {
			receipt := dnsReceipt{dnsResult: dnsResult{id, "operation"}, ObservedAt: "2026-01-02T03:04:05Z", State: tc.state,
				CandidateRevision: tc.candidate, VerifiedRevision: tc.verified, Reason: tc.reason}
			got, err := decodeDNSReply(id, dnsTestJSON(t, receipt), "")
			if (err == nil) != tc.valid {
				t.Fatalf("receipt validation: got %v, error %v", got, err)
			}
		})
	}
	pending := dnsTestJSON(t, dnsReceipt{dnsResult: dnsResult{id, "operation"}, ObservedAt: "2026-01-02T03:04:05Z", State: "pending"})
	for _, bad := range []string{
		strings.Replace(pending, `,"reason":null`, "", 1), pending[:len(pending)-1] + `,"reason":null}`,
		strings.Replace(pending, `"reason"`, `"Reason"`, 1), strings.Replace(pending, `"candidate_revision":null`, `"candidate_revision":"with space"`, 1),
		strings.Replace(pending, "05Z", "05-01:00", 1), strings.Replace(pending, id.CandidateSHA256, strings.Repeat("0", 64), 1),
		pending + " {}", pending[:len(pending)-1] + `,"admission":"new"}`,
	} {
		if _, err := decodeDNSReply(id, bad, ""); err == nil {
			t.Errorf("unexpectedly accepted invalid receipt %s", bad)
		}
	}
}

func TestDNSWireAdmissionRefusalsAndOutcome(t *testing.T) {
	id := dnsTestIdentity("submit")
	request := dnsRequest{dnsExchangeID: id}
	for _, reason := range []string{"stale", "busy", "id_conflict", "repair_required", "retired", "capacity", "unsafe detail"} {
		t.Run(reason, func(t *testing.T) {
			raw := dnsTestJSON(t, dnsRefused{dnsResult{id, "refused"}, reason})
			got, code := dnsExchangeResult(request, raw, "", 0, nil)
			if reason == "unsafe detail" {
				if code != "dns_outcome_unknown" || got != nil {
					t.Fatalf("untrusted reason treated as a refusal: %v %s", got, code)
				}
				return
			}
			if want := (dnsRefused{dnsResult{id, "refused"}, reason}); code != "" || got != want {
				t.Fatalf("typed domain refusal lost: %v %s", got, code)
			}
		})
	}
	for _, tc := range []struct {
		name, want string
		err        error
	}{
		{"explicit no dispatch", "dns_not_submitted", errors.New("session open refused")},
		{"after possible dispatch", "dns_outcome_unknown", ssh.ErrCommandOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, code := dnsExchangeResult(request, "", "", -1, tc.err); got != nil || code != tc.want {
				t.Fatalf("got %v %s; want %s", got, code, tc.want)
			}
		})
	}
}
