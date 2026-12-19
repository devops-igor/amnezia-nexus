package xray

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func evidenceWithFreshness(domain string, scannedAt, expiresAt time.Time) *models.VLESSTargetScanEvidence {
	evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
	evidence.ScannedAt = scannedAt.UTC().Format(time.RFC3339)
	if !expiresAt.IsZero() {
		evidence.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	}
	return evidence
}

// TestRevalidateSelectedTarget_RefusesStalePartialAndSamplelessEvidence proves
// stale, out-of-window, partial or sample-less evidence is refused before any
// resolution or probing, while an explicit fresh expiry is accepted.
func TestRevalidateSelectedTarget_RefusesStalePartialAndSamplelessEvidence(t *testing.T) {
	const domain = "revalidation.example.net"
	const serverHost = "192.0.2.200"
	now := time.Now().UTC()

	refusalEnv := func() (targetRevalidationEnv, *int) {
		calls := 0
		return targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				calls++
				return nil, errors.New("resolver must not be called for refused evidence")
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, errors.New("dialer must not be called for refused evidence")
			},
		}, &calls
	}

	tests := []struct {
		name     string
		evidence *models.VLESSTargetScanEvidence
		want     string
	}{
		{
			name:     "explicit expiry in the past",
			evidence: evidenceWithFreshness(domain, now.Add(-2*time.Minute), now.Add(-time.Minute)),
			want:     "stale",
		},
		{
			name:     "scanned_at older than the bounded freshness window",
			evidence: evidenceWithFreshness(domain, now.Add(-11*time.Minute), time.Time{}),
			want:     "stale",
		},
		{
			name:     "expiry beyond the bounded freshness window",
			evidence: evidenceWithFreshness(domain, now, now.Add(2*time.Hour)),
			want:     "outside the bounded freshness window",
		},
		{
			name:     "explicit expiry before measurement time",
			evidence: evidenceWithFreshness(domain, now, now.Add(-time.Second)),
			want:     "outside the bounded freshness window",
		},
		{
			name: "invalid explicit expiry",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := evidenceWithFreshness(domain, now, time.Time{})
				e.ExpiresAt = "not-a-time"
				return e
			}(),
			want: "no valid expiry time",
		},
		{
			name: "partial observation series",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := evidenceWithFreshness(domain, now, now.Add(5*time.Minute))
				e.Partial = true
				return e
			}(),
			want: "partial",
		},
		{
			name: "no positive observation sample",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := evidenceWithFreshness(domain, now, now.Add(5*time.Minute))
				e.ObservationCount = 3
				e.SuccessCount = 0
				return e
			}(),
			want: "no positive observation sample",
		},
		{
			name: "more successes than observations",
			evidence: func() *models.VLESSTargetScanEvidence {
				e := evidenceWithFreshness(domain, now, now.Add(5*time.Minute))
				e.ObservationCount = 2
				e.SuccessCount = 3
				return e
			}(),
			want: "no positive observation sample",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env, calls := refusalEnv()
			err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), tc.evidence, env)
			if !errors.Is(err, ErrTargetRevalidation) {
				t.Fatalf("error = %v, want ErrTargetRevalidation", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.want)
			}
			if *calls != 0 {
				t.Fatalf("refused evidence caused %d resolve/dial calls, want 0", *calls)
			}
		})
	}

	// Positive control: fresh evidence with complete bounded observation fields
	// and an explicit future expiry proceeds through the real probe.
	t.Run("fresh explicit expiry proceeds", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		calls := 0
		env := targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				calls++
				return []net.IP{net.ParseIP("11.0.0.1")}, nil
			},
			dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, dialAddr)
			},
			rootCAs: rootCAs,
		}
		median, minMS, maxMS := int64(20), int64(10), int64(30)
		evidence := evidenceWithFreshness(domain, now, now.Add(5*time.Minute))
		evidence.ObservationCount = 3
		evidence.SuccessCount = 3
		evidence.SuccessRate = 1
		evidence.MedianMS = &median
		evidence.MinMS = &minMS
		evidence.MaxMS = &maxMS
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("fresh complete evidence refused: %v", err)
		}
		if calls != 1 {
			t.Fatalf("resolver calls = %d, want 1", calls)
		}
	})
}
