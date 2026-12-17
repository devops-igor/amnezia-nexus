package scanner

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
)

func TestScanSNI_PrioritizedRankingGeoAlignedOverAnycastCDN(t *testing.T) {
	ranges := []geodb.IPRange{
		{
			StartIP: 0x68100101, // 104.16.1.1
			EndIP:   0x68100101,
			ASN:     13335, // Cloudflare Anycast CDN
			Country: [2]byte{'U', 'S'},
		},
		{
			StartIP: 0xC000020A, // 192.0.2.10
			EndIP:   0xC000020A,
			ASN:     42708,
			Country: [2]byte{'S', 'E'},
		},
		{
			StartIP: 0xC0000214, // 192.0.2.20
			EndIP:   0xC0000214,
			ASN:     42708,
			Country: [2]byte{'S', 'E'},
		},
	}
	geoDB := geodb.NewGeoDBFromRanges(ranges)

	localDomain := "local-aligned.se"
	cdnDomain := "cdn-anycast.com"

	resLocal := ScanResult{
		Domain:              localDomain,
		Country:             "SE",
		ASN:                 42708,
		RTTMS:               int64Ptr(65),
		TLS13:               true,
		Curve:               "X25519",
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
		NegotiationMeasured: true,
		PassedGeoFilter:     true,
		ProximityScore:      calculateProximityScore("SE", 42708, "SE", 42708),
		Status:              "ok",
	}

	resCDN := ScanResult{
		Domain:              cdnDomain,
		Country:             "US",
		ASN:                 13335,
		RTTMS:               int64Ptr(12),
		TLS13:               true,
		Curve:               "X25519",
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
		NegotiationMeasured: true,
		PassedGeoFilter:     true,
		ProximityScore:      calculateProximityScore("SE", 42708, "US", 13335),
		Status:              "ok",
	}

	if resLocal.ProximityScore != 100 {
		t.Errorf("resLocal score = %d, want 100 (same ASN + same country)", resLocal.ProximityScore)
	}
	if resCDN.ProximityScore != 40 {
		t.Errorf("resCDN score = %d, want 40 (Anycast CDN fallback)", resCDN.ProximityScore)
	}

	results := []ScanResult{resCDN, resLocal}
	RankScanResults(results)

	if results[0].Domain != localDomain {
		t.Fatalf("ranking order failed: expected local domain %q to rank first over CDN %q, but got %q",
			localDomain, cdnDomain, results[0].Domain)
	}
	if results[1].Domain != cdnDomain {
		t.Fatalf("ranking order failed: expected CDN domain %q at index 1, but got %q",
			cdnDomain, results[1].Domain)
	}
	if asn, _, ok := geoDB.Lookup([]byte{192, 0, 2, 10}); !ok || asn != 42708 {
		t.Fatalf("fixture geodb lookup = %d/%v", asn, ok)
	}
}
