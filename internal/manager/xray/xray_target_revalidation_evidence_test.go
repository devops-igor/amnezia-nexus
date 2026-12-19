package xray

import (
	"context"
	"encoding/json"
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
		evidence := evidenceWithFreshness(domain, now, now.Add(models.SNIEvidenceTTL))
		evidence.ObservationCount = 3
		evidence.SuccessCount = 3
		evidence.SuccessRate = 1
		evidence.MedianMS = &median
		evidence.MinMS = &minMS
		evidence.MaxMS = &maxMS
		// Host observation clock skewed two minutes earlier than the panel
		// anchor: admission anchors to scanned_at (the panel observation
		// time), never to the host measured_at.
		evidence.MeasuredAt = now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("fresh complete evidence refused: %v", err)
		}
		if calls != 1 {
			t.Fatalf("resolver calls = %d, want 1", calls)
		}
	})
}

func TestValidateTargetScanEvidence_AuthorshipAnchorAndClockControls(t *testing.T) {
	const domain = "anchor.example.net"
	now := time.Now().UTC()
	anchor := now.Add(-time.Minute)
	hostClock := anchor.Add(-2 * time.Minute)

	evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
	evidence.ScannedAt = anchor.Format(time.RFC3339Nano)
	evidence.MeasuredAt = hostClock.Format(time.RFC3339Nano)
	evidence.ExpiresAt = anchor.Add(models.SNIEvidenceTTL).Format(time.RFC3339Nano)
	evidence.ObservationCount, evidence.SuccessCount, evidence.SuccessRate = 3, 3, 1

	if err := ValidateTargetScanEvidence(domain, evidence); err != nil {
		t.Fatalf("panel-anchored evidence with earlier host clock rejected: %v", err)
	}
	hostAnchored := *evidence
	hostAnchored.ScannedAt = evidence.MeasuredAt
	if err := ValidateTargetScanEvidence(domain, &hostAnchored); err == nil ||
		!strings.Contains(err.Error(), "outside the bounded freshness window") {
		t.Fatalf("host-clock anchor error = %v, want out-of-window refusal", err)
	}
	stale := *evidence
	stale.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339Nano)
	if err := ValidateTargetScanEvidence(domain, &stale); err == nil ||
		!strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale control error = %v, want stale refusal", err)
	}
	outOfWindow := *evidence
	outOfWindow.ExpiresAt = anchor.Add(models.SNIEvidenceTTL + time.Minute).Format(time.RFC3339Nano)
	if err := ValidateTargetScanEvidence(domain, &outOfWindow); err == nil ||
		!strings.Contains(err.Error(), "outside the bounded freshness window") {
		t.Fatalf("out-of-window control error = %v, want out-of-window refusal", err)
	}
}

// TestValidateTargetScanEvidence_ExplicitZeroSamplesVersusOmittedLegacy proves
// the real JSON decoder distinguishes truly omitted legacy counters from an
// explicitly sample-less Phase 5 payload, while retaining a valid positive and
// the existing positive-observation-count failure control.
func TestValidateTargetScanEvidence_ExplicitZeroSamplesVersusOmittedLegacy(t *testing.T) {
	const domain = "samples.example.net"
	base := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	payload["scanned_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	delete(payload, "observation_count")
	delete(payload, "success_count")
	if _, ok := payload["observation_count"]; ok {
		t.Fatal("fixture unexpectedly included observation_count")
	}

	decode := func() (*models.VLESSTargetScanEvidence, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var evidence models.VLESSTargetScanEvidence
		if err := json.Unmarshal(body, &evidence); err != nil {
			t.Fatalf("decode evidence: %v", err)
		}
		return &evidence, ValidateTargetScanEvidence(domain, &evidence)
	}

	if _, err := decode(); err != nil {
		t.Fatalf("omitted legacy counters rejected: %v", err)
	}
	payload["observation_count"], payload["success_count"] = 3, 3
	if _, err := decode(); err != nil {
		t.Fatalf("valid Phase 5 positive rejected: %v", err)
	}
	payload["observation_count"], payload["success_count"] = 3, 0
	if _, err := decode(); err == nil || !strings.Contains(err.Error(), "no positive observation sample") {
		t.Fatalf("positive observation count with zero successes error = %v, want sample refusal", err)
	}
	payload["observation_count"], payload["success_count"] = 0, 0
	if _, err := decode(); err == nil || !strings.Contains(err.Error(), "no positive observation sample") {
		t.Fatalf("explicit zero sample error = %v, want sample refusal", err)
	}
	payload["observation_count"], payload["success_count"] = 0, 3
	if _, err := decode(); err == nil || !strings.Contains(err.Error(), "no positive observation sample") {
		t.Fatalf("zero observations with positive successes error = %v, want sample refusal", err)
	}
	delete(payload, "success_count")
	payload["observation_count"] = 3
	if _, err := decode(); err == nil || !strings.Contains(err.Error(), "no positive observation sample") {
		t.Fatalf("missing success counter error = %v, want sample refusal", err)
	}
	// The nested install wire decoder must preserve the same distinction.
	delete(payload, "observation_count")
	delete(payload, "success_count")
	payload["observation_count"], payload["success_count"] = 0, 0
	nestedBody, err := json.Marshal(map[string]any{
		"protocol": "vless",
		"port":     "443",
		"vless_options": map[string]any{
			"server_name":   domain,
			"scan_evidence": payload,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var request models.InstallProtocolRequest
	if err := json.Unmarshal(nestedBody, &request); err != nil {
		t.Fatalf("decode nested install request: %v", err)
	}
	if request.VLESSOptions == nil || request.VLESSOptions.ScanEvidence == nil {
		t.Fatal("nested scan evidence was not decoded")
	}
	if err := ValidateTargetScanEvidence(domain, request.VLESSOptions.ScanEvidence); err == nil ||
		!strings.Contains(err.Error(), "no positive observation sample") {
		t.Fatalf("nested explicit-zero evidence error = %v, want sample refusal", err)
	}
}
