package xray

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestRevalidateSelectedTarget_EngineProfileEvidence pins the profile contract
// of selection evidence: the scan records the profile it validated, the fresh
// revalidation runs with the same profile, evidence for a different profile is
// refused, and the compatibility class recorded with the evidence must be
// compatible when present.
func TestRevalidateSelectedTarget_EngineProfileEvidence(t *testing.T) {
	const domain = "profile-revalidation.example.net"
	const serverHost = "192.0.2.200"

	t.Run("evidence profile selects the revalidation profile", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.EngineProfile = "modern_pq"
		evidence.Compatibility = "compatible"
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidate with modern_pq evidence: %v", err)
		}
	})

	t.Run("installed profile outranks absent evidence profile", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		scope := RealityEndpointScope{Target: domain, EngineProfile: "modern_pq"}
		if err := revalidateSelectedTarget(context.Background(), serverHost, scope, evidence, env); err != nil {
			t.Fatalf("revalidate with installed modern_pq profile: %v", err)
		}
	})

	t.Run("evidence recorded for another profile is refused before probing", func(t *testing.T) {
		calls := 0
		env := targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				calls++
				return nil, errors.New("resolver must not be called")
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, errors.New("dialer must not be called")
			},
		}
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.EngineProfile = "legacy"
		scope := RealityEndpointScope{Target: domain, EngineProfile: "modern_pq"}
		err := revalidateSelectedTarget(context.Background(), serverHost, scope, evidence, env)
		if !errors.Is(err, ErrTargetRevalidation) {
			t.Fatalf("error = %v, want ErrTargetRevalidation", err)
		}
		if !strings.Contains(err.Error(), "recorded for engine profile") {
			t.Fatalf("error = %v, want the profile mismatch named", err)
		}
		if calls != 0 {
			t.Fatalf("profile mismatch probed %d times, want none", calls)
		}
	})

	t.Run("unsupported evidence profile is refused", func(t *testing.T) {
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.EngineProfile = "mystery_profile"
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, controlledRevalidationEnv(nil, "", nil))
		if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), "unsupported engine profile") {
			t.Fatalf("error = %v, want the unsupported profile refusal", err)
		}
	})

	t.Run("unsupported installed profile is refused before probing", func(t *testing.T) {
		calls := 0
		env := targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				calls++
				return nil, errors.New("resolver must not be called")
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, errors.New("dialer must not be called")
			},
		}
		scope := RealityEndpointScope{Target: domain, EngineProfile: "mystery_profile"}
		err := revalidateSelectedTarget(context.Background(), serverHost, scope, nil, env)
		if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), "unsupported engine profile") ||
			!strings.Contains(err.Error(), "mystery_profile") {
			t.Fatalf("error = %v, want the unsupported configured profile refusal naming it", err)
		}
		if calls != 0 {
			t.Fatalf("unsupported configured profile probed %d times, want none", calls)
		}
	})

	t.Run("evidence class must be compatible when recorded", func(t *testing.T) {
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.Compatibility = "protocol_incompatible"
		err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, controlledRevalidationEnv(nil, "", nil))
		if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), "compatibility class") {
			t.Fatalf("error = %v, want the incompatible evidence class refused", err)
		}
	})

	t.Run("a modern_pq target negotiating the hybrid group is compatible", func(t *testing.T) {
		dialAddr, rootCAs := revalidationTLSServer(t, domain, nil)
		env := controlledRevalidationEnv([]net.IP{net.ParseIP("11.0.0.1")}, dialAddr, rootCAs)
		evidence := compatibleTargetEvidence(domain, []string{"11.0.0.1"})
		evidence.EngineProfile = "modern_pq"
		evidence.Compatibility = "compatible"
		result, err := probeTargetFromDeployment(context.Background(), serverHost, domain, env, "modern_pq")
		if err != nil {
			t.Fatalf("probeTargetFromDeployment: %v", err)
		}
		if result.EngineProfile != "modern_pq" || result.Compatibility != "compatible" {
			t.Fatalf("result = %+v, want a compatible modern_pq observation", result)
		}
		if result.PQCapable == nil || !*result.PQCapable {
			t.Fatalf("result pq_capable = %v, want the hybrid group recorded", result.PQCapable)
		}
		if !targetResultCompatible(result) {
			t.Fatal("a modern_pq observation negotiating the hybrid group must stay compatible")
		}
		// Evidence and the fresh observation of the same profile agree.
		if err := revalidateSelectedTarget(context.Background(), serverHost, targetScope(domain), evidence, env); err != nil {
			t.Fatalf("revalidateSelectedTarget: %v", err)
		}
	})
}

// uniqueSorted returns the sorted distinct values of a recorded observation
// list, so a bounded extra probe of the same endpoint does not change a set
// comparison.
func uniqueSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// TestEvidenceCompatibleAcceptsOnlyAnAcceptedKeyExchangeGroup keeps the
// evidence predicate honest: TLS 1.3, ALPN h2 and an accepted key-exchange
// group (classical X25519 or the modern hybrid group) are all required.
func TestEvidenceCompatibleAcceptsOnlyAnAcceptedKeyExchangeGroup(t *testing.T) {
	base := func() *models.VLESSTargetScanEvidence {
		return &models.VLESSTargetScanEvidence{
			Domain:              "evidence.example.net",
			ResolvedIPs:         []string{"11.0.0.1"},
			ScannedAt:           "2026-01-02T03:04:05Z",
			Scope:               "deployment_host_native",
			Status:              "ok",
			TLS13:               true,
			X25519:              true,
			ALPNH2:              true,
			NegotiationMeasured: true,
		}
	}
	hybrid := true
	for name, tc := range map[string]struct {
		mutate func(*models.VLESSTargetScanEvidence)
		want   bool
	}{
		"classical x25519":      {mutate: func(*models.VLESSTargetScanEvidence) {}, want: true},
		"hybrid group recorded": {mutate: func(e *models.VLESSTargetScanEvidence) { e.X25519 = false; e.PQCapable = &hybrid }, want: true},
		"modern_pq unobserved group": {mutate: func(e *models.VLESSTargetScanEvidence) {
			e.X25519 = false
			e.EngineProfile = "modern_pq"
			e.GroupUnobserved = true
		}, want: true},
		"unobserved group without profile": {mutate: func(e *models.VLESSTargetScanEvidence) { e.X25519 = false; e.GroupUnobserved = true }, want: false},
		"unobserved group on legacy": {mutate: func(e *models.VLESSTargetScanEvidence) {
			e.X25519 = false
			e.EngineProfile = "legacy"
			e.GroupUnobserved = true
		}, want: false},
		"no accepted group":        {mutate: func(e *models.VLESSTargetScanEvidence) { e.X25519 = false }, want: false},
		"pq not negotiated":        {mutate: func(e *models.VLESSTargetScanEvidence) { e.X25519 = false; notPQ := false; e.PQCapable = &notPQ }, want: false},
		"tls 1.3 missing":          {mutate: func(e *models.VLESSTargetScanEvidence) { e.TLS13 = false }, want: false},
		"alpn h2 missing":          {mutate: func(e *models.VLESSTargetScanEvidence) { e.ALPNH2 = false }, want: false},
		"negotiation not measured": {mutate: func(e *models.VLESSTargetScanEvidence) { e.NegotiationMeasured = false }, want: false},
		"not an ok observation":    {mutate: func(e *models.VLESSTargetScanEvidence) { e.Status = "tls_failed" }, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			evidence := base()
			tc.mutate(evidence)
			if got := evidenceCompatible(evidence); got != tc.want {
				t.Fatalf("evidenceCompatible = %t, want %t", got, tc.want)
			}
		})
	}
}
