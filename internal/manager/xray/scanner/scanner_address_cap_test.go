package scanner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// The deployment helper refuses a resolver answer that exceeds the bounded
// answer cap with an explicit refusal token, so the scan result can name the
// over-cap refusal instead of a generic DNS failure.
func TestResolveReplyTooManyAddressesToken(t *testing.T) {
	t.Run("too many addresses token", func(t *testing.T) {
		_, err := parseResolveReply([]byte(`{"reason":"too_many_addresses","status":"dns_failed"}`))
		if !errors.Is(err, errCandidateTooManyAddresses) {
			t.Fatalf("error = %v, want candidate too-many-addresses refusal", err)
		}
		if errors.Is(err, errCandidateDNS) {
			t.Fatalf("over-cap refusal also matched generic DNS failure: %v", err)
		}
		if errors.Is(err, ErrDeploymentProbeUnavailable) {
			t.Fatalf("over-cap refusal reported the helper unavailable: %v", err)
		}
	})
	t.Run("plain dns failure stays generic", func(t *testing.T) {
		_, err := parseResolveReply([]byte(`{"status":"dns_failed"}`))
		if !errors.Is(err, errCandidateDNS) {
			t.Fatalf("error = %v, want generic candidate DNS failure", err)
		}
		if errors.Is(err, errCandidateTooManyAddresses) {
			t.Fatalf("generic DNS failure also matched the over-cap refusal: %v", err)
		}
	})
	for name, raw := range map[string]string{
		"unknown reason token":  `{"status":"dns_failed","reason":"mystery"}`,
		"reason beside answers": `{"status":"dns_failed","reason":"too_many_addresses","answers":[]}`,
		"reason beside ok":      `{"status":"ok","reason":"too_many_addresses","answers":[],"families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"null reason":           `{"status":"dns_failed","reason":null}`,
		"empty reason":          `{"status":"dns_failed","reason":""}`,
		"duplicate reason":      `{"status":"dns_failed","reason":"too_many_addresses","reason":"too_many_addresses"}`,
		"reason as object":      `{"status":"dns_failed","reason":{}}`,
		"too many answers in ok reply": `{"status":"ok","answers":[` +
			`{"address":"11.0.0.1","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"no_data"},"reason":"too_many_addresses"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseResolveReply([]byte(raw)); !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("malformed resolve reply accepted: %v", err)
			}
		})
	}
}

func TestScanSNIOverCapResolutionIsCandidateRefusal(t *testing.T) {
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return ResolveObservation{}, errCandidateTooManyAddresses
		},
		measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
			t.Fatal("an over-cap candidate reached a measurement request")
			return AddressMeasurement{}, nil
		},
	}
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "dns_failed" || row.Reason != CandidateTooManyAddressesReason {
		t.Fatalf("over-cap row = %+v, want dns_failed with reason %q", row, CandidateTooManyAddressesReason)
	}
	if row.Compatibility != "" {
		t.Fatalf("over-cap row compatibility = %q, want unclassified", row.Compatibility)
	}
}

func TestTunneledResolutionOverCapIsCandidateRefusal(t *testing.T) {
	over := make([]netip.Addr, 0, maxDNSAnswers+1)
	for i := 0; i <= maxDNSAnswers; i++ {
		over = append(over, netip.MustParseAddr("203.0.114.10"))
	}
	_, err := resolveCandidate(context.Background(), func(context.Context, string, string) ([]netip.Addr, error) {
		return over, nil
	}, scanFixtureDomain, nil)
	if !errors.Is(err, errCandidateTooManyAddresses) {
		t.Fatalf("over-cap lookup error = %v, want too-many-addresses refusal", err)
	}
	// Control: an empty answer stays a generic DNS failure.
	_, err = resolveCandidate(context.Background(), func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, nil
	}, scanFixtureDomain, nil)
	if !errors.Is(err, errCandidateDNS) || errors.Is(err, errCandidateTooManyAddresses) {
		t.Fatalf("empty lookup error = %v, want generic DNS failure only", err)
	}
}
